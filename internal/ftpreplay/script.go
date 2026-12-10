// Package ftpreplay coordinates FTP control and negotiated data connections,
// including fresh TLS re-termination for explicit and implicit FTPS captures.
package ftpreplay

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/kvmukilan/livewire/internal/adapters"
	"github.com/kvmukilan/livewire/internal/dissect"
	"github.com/kvmukilan/livewire/internal/replay"
	"github.com/kvmukilan/livewire/internal/tlsreplay"
)

type Turn struct {
	Direction  replay.Direction
	Message    replay.Message
	CapturedAt replay.CapturePoint
	FromTLS    bool
}

type Script struct {
	Turns       []Turn
	Explicit    bool
	Implicit    bool
	ProtectData bool
}

// BuildScript reconstructs the control chronology. keylog is required only
// when captured control bytes contain TLS records.
func BuildScript(session *replay.Session, keylog *tlsreplay.KeyLog) (Script, error) {
	if session == nil || session.Transport != replay.TransportTCP {
		return Script{}, fmt.Errorf("ftpreplay: a TCP control session is required")
	}
	client, server, err := replay.TCPPayloadTimelines(session)
	if err != nil {
		return Script{}, err
	}
	clientTLS := findTLSStart(client.Data, 0)
	serverTLS := findTLSStart(server.Data, 0)
	implicit := clientTLS == 0 && serverTLS == 0 && dissect.DetectTLS(client.Data).IsTLS
	authEnd, explicit := ExplicitTLSUpgrade(client.Data, server.Data)
	if explicit {
		clientTLS = findTLSStart(client.Data, authEnd)
		serverTLS = findTLSStart(server.Data, 0)
		if clientTLS < 0 || serverTLS < 0 {
			return Script{}, fmt.Errorf("ftpreplay: AUTH TLS is present but encrypted control records are incomplete")
		}
	}
	if !implicit && !explicit {
		turns, err := timedPlainTurns(client, server, len(client.Data), len(server.Data))
		if err != nil {
			return Script{}, err
		}
		return checkedScript(turns, false, false)
	}
	if keylog == nil {
		return Script{}, fmt.Errorf("ftpreplay: FTPS capture requires a matching NSS key log")
	}
	var turns []Turn
	if explicit {
		plain, err := timedPlainTurns(client, server, clientTLS, serverTLS)
		if err != nil {
			return Script{}, err
		}
		turns = append(turns, plain...)
	}
	completion := func(timeline replay.TCPStreamTimeline, offset int) tlsreplay.RecordCompletion {
		return func(start, end int) (replay.CapturePoint, bool) {
			return timeline.CompletionPoint(offset+start, offset+end)
		}
	}
	messages, err := tlsreplay.NewDecryptor(keylog).DecryptFlowTimed(
		client.Data[clientTLS:], server.Data[serverTLS:],
		completion(client, clientTLS), completion(server, serverTLS),
	)
	if err != nil {
		return Script{}, fmt.Errorf("ftpreplay: decrypt control channel: %w", err)
	}
	ftp := adapters.FTP{}
	for _, app := range tlsreplay.ConversationOrder(messages) {
		direction := replay.ClientToServer
		if app.Role == tlsreplay.FromServer {
			direction = replay.ServerToClient
		}
		decoded, err := ftp.Decode(direction, app.Data)
		if err != nil {
			return Script{}, fmt.Errorf("ftpreplay: decode decrypted FTP: %w", err)
		}
		for _, message := range decoded {
			turns = append(turns, Turn{Direction: direction, Message: message, CapturedAt: replay.CapturePoint{At: app.CapturedAt, PacketIndex: app.CapturedPacket}, FromTLS: true})
		}
	}
	sortTurns(turns)
	return checkedScript(turns, explicit, implicit)
}

const authTLS = "AUTH TLS\r\n"

// ExplicitTLSUpgrade reports whether the client's AUTH TLS commands started
// explicit FTPS, and where the AUTH TLS that did so ends (otherwise the end of
// the last AUTH TLS, or -1 if there is none). Clients such as FileZilla, lftp
// and curl --ssl continue in clear text after a refusal (500, 502, 504, 530),
// and a client may retry after a transient refusal (431), so each AUTH TLS is
// judged by its own final reply. An AUTH TLS upgrades when its reply is 2xx,
// when the capture ends before its reply (so TLS records are still required),
// or when the client follows it directly with a TLS record.
//
// Replies are matched by count: the greeting, then one final reply per
// command. A capture that starts after the greeting shifts this by one, so a
// refused AUTH TLS followed by a 2xx reply to the next command is read as
// accepted, and BuildScript then reports missing TLS records.
func ExplicitTLSUpgrade(client, server []byte) (authEnd int, upgraded bool) {
	authEnd = -1
	commands := 0
	for start := 0; start < len(client); commands++ {
		if len(client)-start >= len(authTLS) && bytes.EqualFold(client[start:start+len(authTLS)], []byte(authTLS)) {
			authEnd = start + len(authTLS)
			// TLS right after the command also proves an upgrade, whatever the
			// matched reply says.
			if code, ok := finalReplyCode(server, commands+1); !ok || code/100 == 2 || tlsRecordAt(client, authEnd) {
				return authEnd, true
			}
		}
		next := bytes.IndexByte(client[start:], '\n')
		if next < 0 {
			break
		}
		start += next + 1
	}
	return authEnd, false
}

// finalReplyCode returns the code of the index-th complete final reply in a
// server control stream, skipping 1xx preliminary replies and following
// multi-line replies to their closing line.
func finalReplyCode(server []byte, index int) (int, bool) {
	multi := ""
	for {
		end := bytes.IndexByte(server, '\n')
		if end < 0 {
			return 0, false
		}
		line := strings.TrimRight(string(server[:end]), "\r")
		server = server[end+1:]
		if len(line) < 3 || line[0] < '0' || line[0] > '9' || line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9' {
			continue
		}
		if multi != "" && line[:3] != multi {
			continue
		}
		if len(line) > 3 && line[3] == '-' {
			if multi == "" {
				multi = line[:3]
			}
			continue
		}
		if len(line) > 3 && line[3] != ' ' {
			continue
		}
		multi = ""
		code, _ := strconv.Atoi(line[:3])
		if code/100 == 1 {
			continue
		}
		if index == 0 {
			return code, true
		}
		index--
	}
}

func timedPlainTurns(client, server replay.TCPStreamTimeline, clientEnd, serverEnd int) ([]Turn, error) {
	ftp := adapters.FTP{}
	var turns []Turn
	for _, half := range []struct {
		direction replay.Direction
		timeline  replay.TCPStreamTimeline
		end       int
	}{{replay.ClientToServer, client, clientEnd}, {replay.ServerToClient, server, serverEnd}} {
		if half.end == 0 {
			continue
		}
		decoded, err := ftp.Decode(half.direction, half.timeline.Data[:half.end])
		if err != nil {
			return nil, err
		}
		offset := 0
		for _, message := range decoded {
			end := offset + len(message.Raw)
			point, ok := half.timeline.CompletionPoint(offset, end)
			if !ok {
				return nil, fmt.Errorf("ftpreplay: no capture point for control bytes %d..%d", offset, end)
			}
			turns = append(turns, Turn{Direction: half.direction, Message: message, CapturedAt: point})
			offset = end
		}
	}
	sortTurns(turns)
	return turns, nil
}

func sortTurns(turns []Turn) {
	sort.SliceStable(turns, func(i, j int) bool {
		if turns[i].CapturedAt.At != turns[j].CapturedAt.At {
			return turns[i].CapturedAt.At < turns[j].CapturedAt.At
		}
		return turns[i].CapturedAt.PacketIndex < turns[j].CapturedAt.PacketIndex
	})
}

func findTLSStart(data []byte, start int) int {
	for i := start; i+5 <= len(data); i++ {
		if tlsRecordAt(data, i) {
			return i
		}
	}
	return -1
}

// tlsRecordAt reports whether a complete TLS record starts at data[i].
func tlsRecordAt(data []byte, i int) bool {
	if i < 0 || i+5 > len(data) || data[i] < 20 || data[i] > 23 || data[i+1] != 3 {
		return false
	}
	n := int(data[i+3])<<8 | int(data[i+4])
	return n > 0 && i+5+n <= len(data)
}

func checkedScript(turns []Turn, explicit, implicit bool) (Script, error) {
	settings, err := transferSettings(turns)
	if err != nil {
		return Script{}, err
	}
	script := Script{Turns: turns, Explicit: explicit, Implicit: implicit}
	for _, setting := range settings {
		script.ProtectData = script.ProtectData || setting.protected
	}
	return script, nil
}

type dataSetting struct{ protected, active bool }

// transferStarted reports, for each captured transfer command in order,
// whether the captured server opened the transfer with a 1xx reply. A refused
// transfer moved no data and may have no data session in the capture.
func transferStarted(turns []Turn) []bool {
	var started []bool
	var pending []int
	for _, turn := range turns {
		fields := strings.Fields(string(turn.Message.Raw))
		if len(fields) == 0 {
			continue
		}
		if turn.Direction == replay.ClientToServer {
			if isTransferCommand(strings.ToUpper(fields[0])) {
				pending = append(pending, len(started))
				started = append(started, false)
			} else {
				pending = append(pending, -1)
			}
			continue
		}
		if len(pending) == 0 || len(fields[0]) < 3 {
			continue
		}
		class := fields[0][0]
		if class == '1' && pending[0] >= 0 {
			started[pending[0]] = true
		}
		if class != '1' {
			pending = pending[1:]
		}
	}
	return started
}

// transferDataIndexes maps each captured transfer command to its entry in the
// mapped data sessions, or -1 for a refused transfer that has none. The mapped
// sessions hold either one session per transfer command or, when a refused
// transfer left no data session behind, one per started transfer.
func transferDataIndexes(turns []Turn, sessions int) ([]int, error) {
	started := transferStarted(turns)
	out := make([]int, len(started))
	if sessions == len(started) {
		for i := range out {
			out[i] = i
		}
		return out, nil
	}
	next := 0
	for i, ok := range started {
		out[i] = -1
		if ok {
			out[i] = next
			next++
		}
	}
	if next != sessions {
		return nil, fmt.Errorf("ftpreplay: %d data session(s) mapped for %d transfer command(s), %d of which the captured server started", sessions, len(started), next)
	}
	return out, nil
}

// transferSettings follows final control replies, so rejected PROT commands
// never change protection and accepted PROT C applies only to later transfers.
func transferSettings(turns []Turn) ([]dataSetting, error) {
	type command struct {
		name, argument string
		transfer       int
	}
	var pending []command
	var settings []dataSetting
	var current dataSetting
	for _, turn := range turns {
		fields := strings.Fields(string(turn.Message.Raw))
		if len(fields) == 0 {
			continue
		}
		if turn.Direction == replay.ClientToServer {
			cmd := command{name: strings.ToUpper(fields[0]), transfer: -1}
			if len(fields) > 1 {
				cmd.argument = strings.ToUpper(fields[1])
			}
			if isTransferCommand(cmd.name) {
				cmd.transfer = len(settings)
				settings = append(settings, current)
			}
			pending = append(pending, cmd)
			continue
		}
		if len(pending) == 0 {
			continue
		} // Server greeting.
		codeText := fields[0]
		if len(codeText) < 3 {
			return nil, fmt.Errorf("ftpreplay: malformed control reply while determining data protection")
		}
		code, err := strconv.Atoi(codeText[:3])
		if err != nil {
			return nil, fmt.Errorf("ftpreplay: invalid control reply while determining data protection")
		}
		cmd := pending[0]
		if code/100 == 2 {
			switch cmd.name {
			case "PROT":
				switch cmd.argument {
				case "P":
					current.protected = true
				case "C":
					current.protected = false
				default:
					return nil, fmt.Errorf("ftpreplay: accepted PROT %s is unsupported; only C and P are supported", cmd.argument)
				}
			case "PORT", "EPRT":
				current.active = true
			case "PASV", "EPSV":
				current.active = false
			}
		}
		if code/100 == 1 && cmd.transfer >= 0 {
			settings[cmd.transfer] = current
		}
		if code/100 != 1 {
			pending = pending[1:]
		}
	}
	return settings, nil
}
