package ftpreplay

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/replay"
)

// capturedFTP builds a control session from "C:"/"S:" lines. %d in a line is
// replaced by the next captured passive port.
func capturedFTP(lines ...string) *replay.Session {
	session := &replay.Session{ID: "tcp-0", Transport: replay.TransportTCP,
		Client: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.10"), Port: 41000},
		Server: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.20"), Port: 21}}
	for i, line := range lines {
		direction := replay.ServerToClient
		if strings.HasPrefix(line, "C:") {
			direction = replay.ClientToServer
		}
		session.Events = append(session.Events, replay.Event{PacketIndex: i * 10, At: time.Duration(i) * time.Millisecond, Direction: direction, Payload: []byte(line[2:] + "\r\n")})
	}
	return session
}

func capturedFTPData(id string, port uint16, packet int, payload string) *replay.Session {
	return &replay.Session{ID: id, Transport: replay.TransportTCP,
		Client: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.10"), Port: 42000},
		Server: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.20"), Port: port},
		Events: []replay.Event{{PacketIndex: packet, Direction: replay.ServerToClient, Payload: []byte(payload)}}}
}

// liveFTP serves one control connection. Each command is answered by replies
// from the table; a reply of the form "DATA:<payload>" sends 150, the payload
// on the passive data connection, then 226. "%PASV%" is replaced by the live
// passive endpoint in pasvFormat.
func liveFTP(t *testing.T, pasvFormat string, replies map[string]string) (string, chan error) {
	t.Helper()
	control, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	data, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { control.Close(); data.Close() })
	port := data.Addr().(*net.TCPAddr).Port
	done := make(chan error, 1)
	go func() {
		conn, err := control.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		fmt.Fprint(conn, "220 ready\r\n")
		var dataConn net.Conn
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				done <- fmt.Errorf("control read: %w", err)
				return
			}
			command := strings.TrimSpace(line)
			reply, ok := replies[command]
			if !ok {
				done <- fmt.Errorf("unexpected command %q", command)
				return
			}
			switch {
			case reply == "%PASV%":
				fmt.Fprintf(conn, pasvFormat+"\r\n", port>>8, port&255)
				if dataConn, err = data.Accept(); err != nil {
					done <- err
					return
				}
			case strings.HasPrefix(reply, "DATA:"):
				fmt.Fprint(conn, "150 opening data\r\n")
				fmt.Fprint(dataConn, reply[5:])
				dataConn.Close()
				fmt.Fprint(conn, "226 transfer complete\r\n")
			default:
				fmt.Fprint(conn, reply+"\r\n")
			}
			if command == "QUIT" {
				done <- nil
				return
			}
		}
	}()
	return control.Addr().String(), done
}

func runCapturedFTP(t *testing.T, address string, control *replay.Session, data ...*replay.Session) (Result, error) {
	t.Helper()
	script, err := BuildScript(control, nil)
	if err != nil {
		t.Fatalf("capture was refused: %v", err)
	}
	trace := &replay.Trace{Packets: 1000, Sessions: append([]*replay.Session{control}, data...)}
	mapped, err := MatchDataSessions(trace, control, script)
	if err != nil {
		t.Fatalf("data sessions were not mapped: %v", err)
	}
	mapped, err = PrepareDataSessions(control, script, mapped, nil)
	if err != nil {
		t.Fatalf("data sessions were not prepared: %v", err)
	}
	return RunContext(context.Background(), Config{Control: control, Data: mapped, Address: address, Script: script, Timeout: 5 * time.Second, Verify: replay.VerifyStrict})
}

// A FileZilla, WinSCP or lftp session lists directories with MLSD and sends
// housekeeping commands such as SITE and XPWD. The capture used to be refused
// as "malformed command line" before anything was sent.
func TestFTPReplaysMLSDListingAndCommonClientCommands(t *testing.T) {
	listing := "type=file;size=9; file.bin\r\n"
	control := capturedFTP(
		"S:220 ready", "C:USER u", "S:331 password", "C:PASS p", "S:230 in",
		"C:OPTS UTF8 ON", "S:200 ok", "C:XPWD", "S:257 \"/\"", "C:SITE CHMOD 644 file.bin", "S:200 ok",
		"C:PASV", "S:227 Entering Passive Mode (192,0,2,20,156,64)", "C:MLSD", "S:150 opening data", "S:226 transfer complete",
		"C:ALLO 9", "S:202 ignored", "C:QUIT", "S:221 bye")
	address, done := liveFTP(t, "227 Entering Passive Mode (127,0,0,1,%d,%d)", map[string]string{
		"USER u": "331 password", "PASS p": "230 in", "OPTS UTF8 ON": "200 ok", "XPWD": "257 \"/\"",
		"SITE CHMOD 644 file.bin": "200 ok", "PASV": "%PASV%", "MLSD": "DATA:" + listing, "ALLO 9": "202 ignored", "QUIT": "221 bye",
	})
	result, err := runCapturedFTP(t, address, control, capturedFTPData("tcp-1", 40000, 125, listing))
	if err != nil || !result.Completed || len(result.Transfers) != 1 || !result.Transfers[0].Matched || result.Transfers[0].Command != "MLSD" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A refused transfer consumes no data. The next transfer must still be
// compared with its own captured data session, not the refused one's.
func TestFTPRefusedTransferKeepsLaterTransferOnItsOwnData(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []*replay.Session
	}{
		// Passive clients usually connect before sending RETR, so the refused
		// transfer leaves an empty data session in the capture.
		{"empty data session captured", []*replay.Session{capturedFTPData("tcp-1", 40000, 65, ""), capturedFTPData("tcp-2", 40001, 105, "hello ftp")}},
		// Nothing connects when the client waits for the 1xx reply first, or
		// in active mode, where the server only connects to start a transfer.
		{"no data session captured", []*replay.Session{capturedFTPData("tcp-2", 40001, 105, "hello ftp")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := capturedFTP(
				"S:220 ready", "C:USER u", "S:331 password", "C:PASS p", "S:230 in",
				"C:PASV", "S:227 Entering Passive Mode (192,0,2,20,156,64)", "C:RETR missing.bin", "S:550 no such file",
				"C:PASV", "S:227 Entering Passive Mode (192,0,2,20,156,65)", "C:RETR file.bin", "S:150 opening data", "S:226 transfer complete",
				"C:QUIT", "S:221 bye")
			address, done := liveFTP(t, "227 Entering Passive Mode (127,0,0,1,%d,%d)", map[string]string{
				"USER u": "331 password", "PASS p": "230 in", "PASV": "%PASV%",
				"RETR missing.bin": "550 no such file", "RETR file.bin": "DATA:hello ftp", "QUIT": "221 bye",
			})
			result, err := runCapturedFTP(t, address, control, tc.data...)
			if err != nil || !result.Completed || len(result.Transfers) != 1 || !result.Transfers[0].Matched || result.Transfers[0].SessionID != "tcp-2" {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// FileZilla, lftp and curl --ssl try AUTH TLS first and continue in clear text
// when the server refuses it. Only an accepted AUTH starts explicit FTPS.
func TestFTPRefusedAUTHTLSReplaysInClearText(t *testing.T) {
	for _, refusal := range []string{"500 unknown command", "502 not implemented", "504 not supported", "530 not logged in"} {
		t.Run(refusal[:3], func(t *testing.T) {
			control := capturedFTP(
				"S:220 ready", "C:AUTH TLS", "S:"+refusal, "C:USER anonymous", "S:331 password",
				"C:PASS x", "S:230 in", "C:QUIT", "S:221 bye")
			script, err := BuildScript(control, nil)
			if err != nil || script.Explicit || script.Implicit || len(script.Turns) != 9 {
				t.Fatalf("script=%+v err=%v", script, err)
			}
			address, done := liveFTP(t, "", map[string]string{
				"AUTH TLS": refusal, "USER anonymous": "331 password", "PASS x": "230 in", "QUIT": "221 bye",
			})
			result, err := runCapturedFTP(t, address, control)
			if err != nil || !result.Completed || result.TLS {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAcceptedAUTHTLSStillRequiresEncryptedRecords(t *testing.T) {
	control := capturedFTP("S:220 ready", "C:AUTH TLS", "S:234 proceed", "C:USER anonymous", "S:331 password")
	if _, err := BuildScript(control, nil); err == nil || !strings.Contains(err.Error(), "encrypted control records are incomplete") {
		t.Fatalf("error=%v", err)
	}
	// Multi-line and preliminary replies before AUTH do not shift the match.
	refused := capturedFTP("S:220-welcome", "S:220 ready", "C:FEAT", "S:211-features", "S: UTF8", "S:211 end",
		"C:AUTH TLS", "S:502 no", "C:QUIT", "S:221 bye")
	if script, err := BuildScript(refused, nil); err != nil || script.Explicit {
		t.Fatalf("script=%+v err=%v", script, err)
	}
	client, server, err := replay.TCPPayloadStreams(refused)
	if err != nil {
		t.Fatal(err)
	}
	if end, upgraded := ExplicitTLSUpgrade(client, server); upgraded || end < 0 {
		t.Fatalf("end=%d upgraded=%v", end, upgraded)
	}
	// Without the greeting the refusal is still matched to the next reply.
	noGreeting := capturedFTP("C:AUTH TLS", "S:530 no", "C:USER anonymous", "S:331 password", "C:QUIT", "S:221 bye")
	if script, err := BuildScript(noGreeting, nil); err != nil || script.Explicit {
		t.Fatalf("script=%+v err=%v", script, err)
	}
}

// A client may retry AUTH TLS after a transient refusal. The accepted retry,
// not the first attempt, decides explicit FTPS and where TLS starts.
func TestRetriedAUTHTLSIsExplicitFTPS(t *testing.T) {
	record := []byte{22, 3, 1, 0, 1, 1}
	for _, tc := range []struct{ name, secondReply string }{
		{"accepted retry", "234 ok"},
		// TLS right after the command proves the upgrade even if the
		// matched reply looks like a refusal.
		{"tls follows refusal-looking reply", "431 later"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := &replay.Session{ID: "tcp-0", Transport: replay.TransportTCP, Events: []replay.Event{
				{PacketIndex: 0, Direction: replay.ServerToClient, Payload: []byte("220 hi\r\n")},
				{PacketIndex: 1, Direction: replay.ClientToServer, Payload: []byte("AUTH TLS\r\n")},
				{PacketIndex: 2, Direction: replay.ServerToClient, Payload: []byte("431 later\r\n")},
				{PacketIndex: 3, Direction: replay.ClientToServer, Payload: []byte("AUTH TLS\r\n")},
				{PacketIndex: 4, Direction: replay.ServerToClient, Payload: []byte(tc.secondReply + "\r\n")},
				{PacketIndex: 5, Direction: replay.ClientToServer, Payload: record},
				{PacketIndex: 6, Direction: replay.ServerToClient, Payload: record},
			}}
			client, server, err := replay.TCPPayloadStreams(session)
			if err != nil {
				t.Fatal(err)
			}
			if end, upgraded := ExplicitTLSUpgrade(client, server); !upgraded || end != 2*len(authTLS) {
				t.Fatalf("end=%d upgraded=%v", end, upgraded)
			}
			if _, err := BuildScript(session, nil); err == nil || !strings.Contains(err.Error(), "key log") {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

// RFC 959 does not require parentheses around the PASV endpoint, and some
// embedded servers print the bare tuple.
func TestFTPPassiveReplyWithoutParentheses(t *testing.T) {
	control := capturedFTP(
		"S:220 ready", "C:PASV", "S:227 Entering Passive Mode 192,0,2,20,156,64", "C:RETR file.bin", "S:150 opening data", "S:226 transfer complete",
		"C:QUIT", "S:221 bye")
	address, done := liveFTP(t, "227 Entering Passive Mode 127,0,0,1,%d,%d", map[string]string{
		"PASV": "%PASV%", "RETR file.bin": "DATA:hello ftp", "QUIT": "221 bye",
	})
	result, err := runCapturedFTP(t, address, control, capturedFTPData("tcp-1", 40000, 25, "hello ftp"))
	if err != nil || !result.Completed || len(result.Transfers) != 1 || !result.Transfers[0].Matched {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
