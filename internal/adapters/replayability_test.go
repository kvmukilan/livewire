package adapters

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/pcapio"
	"github.com/kvmukilan/livewire/internal/replay"
)

type capturedTurn struct {
	fromClient bool
	payload    []byte
}

func sent(parts ...[]byte) capturedTurn     { return capturedTurn{true, joinBytes(parts...)} }
func received(parts ...[]byte) capturedTurn { return capturedTurn{false, joinBytes(parts...)} }

func joinBytes(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// replayAgainst replays captured turns against serve, which plays the live
// device on a loopback listener.
func replayAgainst(t *testing.T, adapter replay.Adapter, port uint16, turns []capturedTurn, serve func(net.Conn)) (replay.TransportResult, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		serve(conn)
	}()
	session := &replay.Session{ID: "tcp-0", Transport: replay.TransportTCP,
		Client: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.10"), Port: 40000},
		Server: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.20"), Port: port}}
	for _, turn := range turns {
		direction := replay.ServerToClient
		if turn.fromClient {
			direction = replay.ClientToServer
		}
		session.Events = append(session.Events, replay.Event{Direction: direction, Record: &pcapio.Record{}, Payload: turn.payload})
	}
	return replay.RunTCPSemanticContext(context.Background(), replay.TCPSemanticConfig{
		Session: session, TargetIP: netip.MustParseAddr("127.0.0.1"), Adapter: adapter, Verify: replay.VerifyLenient, Timeout: time.Second,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
		},
	})
}

// exchange is one step of a scripted binary device: read exactly the request,
// then write the reply.
type exchange struct{ request, reply []byte }

func scriptedDevice(steps ...exchange) func(net.Conn) {
	return func(conn net.Conn) {
		for _, step := range steps {
			if _, err := io.ReadFull(conn, make([]byte, len(step.request))); err != nil {
				return
			}
			if _, err := conn.Write(step.reply); err != nil {
				return
			}
		}
		_, _ = io.Copy(io.Discard, conn)
	}
}

// httpDevice answers each request head with respond's result.
func httpDevice(respond func(index int, head string) string) func(net.Conn) {
	return func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		for index := 0; ; index++ {
			var head strings.Builder
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if line == "\r\n" {
					break
				}
				head.WriteString(line)
			}
			if _, err := io.WriteString(conn, respond(index, head.String())); err != nil {
				return
			}
		}
	}
}

func requireMatched(t *testing.T, result replay.TransportResult, err error) {
	t.Helper()
	if err != nil || !result.Completed || !result.Verified || !result.Matched {
		t.Fatalf("replay did not match: err=%v result=%+v", err, result)
	}
}

const httpOK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// The adapter frames and sends requests that net/http refuses to parse. Cookie
// bookkeeping used to run them through net/http and abort the replay before
// the request was sent.
func TestHTTPReplaysRequestsNetHTTPRejects(t *testing.T) {
	for name, request := range map[string]string{
		"invalid percent-escape in path": "GET /cgi-bin/a%zz HTTP/1.1\r\nHost: device\r\n\r\n",
		"repeated Host field":            "GET /a HTTP/1.1\r\nHost: device\r\nHost: device\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			result, err := replayAgainst(t, HTTP{}, 80, []capturedTurn{sent([]byte(request)), received([]byte(httpOK))},
				httpDevice(func(int, string) string { return httpOK }))
			requireMatched(t, result, err)
		})
	}
}

// Cookies set by the live device still reach later requests when the request
// that earned them has a path net/http cannot parse.
func TestHTTPLearnsCookiesFromUnparsableRequestPath(t *testing.T) {
	login := "HTTP/1.1 200 OK\r\nSet-Cookie: sid=captured; Path=/\r\nContent-Length: 2\r\n\r\nok"
	var cookie string
	result, err := replayAgainst(t, HTTP{}, 80, []capturedTurn{
		sent([]byte("GET /login%zz HTTP/1.1\r\nHost: device\r\n\r\n")), received([]byte(login)),
		sent([]byte("GET /status HTTP/1.1\r\nHost: device\r\nCookie: sid=captured\r\n\r\n")), received([]byte(httpOK)),
	}, httpDevice(func(index int, head string) string {
		if index == 0 {
			return strings.Replace(login, "captured", "live", 1)
		}
		for _, line := range strings.Split(head, "\r\n") {
			if strings.HasPrefix(line, "Cookie: ") {
				cookie = line
			}
		}
		return httpOK
	}))
	requireMatched(t, result, err)
	if cookie != "Cookie: sid=live" {
		t.Fatalf("second request carried %q, want the live cookie", cookie)
	}
}

// Responses the adapter frames correctly must also be comparable. net/http
// rejects "Transfer-Encoding: identity"; a byte-identical live response used
// to abort the replay with "unsupported transfer encoding".
func TestHTTPComparesResponsesNetHTTPRejects(t *testing.T) {
	response := "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nSet-Cookie: a=b\r\n\r\nhello"
	result, err := replayAgainst(t, HTTP{}, 80, []capturedTurn{sent([]byte("GET /a HTTP/1.0\r\nHost: device\r\n\r\n")), received([]byte(response))},
		func(conn net.Conn) {
			httpDevice(func(index int, _ string) string {
				if index == 0 {
					return response
				}
				return ""
			})(&closeAfterWrite{Conn: conn})
		})
	requireMatched(t, result, err)
}

// closeAfterWrite ends a close-delimited response.
type closeAfterWrite struct{ net.Conn }

func (c *closeAfterWrite) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	return n, err
}

// A body in a content coding Livewire cannot decode (Brotli, zstd) is compared
// in its encoded form. The same bytes used to be reported as a different body.
func TestHTTPUnsupportedContentEncodingComparesEncodedBody(t *testing.T) {
	response := func(body string) string {
		return "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 4\r\n\r\n" + body
	}
	request := []byte("GET /a HTTP/1.1\r\nHost: device\r\n\r\n")
	result, err := replayAgainst(t, HTTP{}, 80, []capturedTurn{sent(request), received([]byte(response("\x8b\x00\x80o")))},
		httpDevice(func(int, string) string { return response("\x8b\x00\x80o") }))
	requireMatched(t, result, err)

	result, err = replayAgainst(t, HTTP{}, 80, []capturedTurn{sent(request), received([]byte(response("\x8b\x00\x80o")))},
		httpDevice(func(int, string) string { return response("\x8b\x00\x80x") }))
	if err != nil || !result.Completed || result.Matched || len(result.Differences) != 1 || result.Differences[0].Field != "body" {
		t.Fatalf("a different encoded body must still be reported: err=%v result=%+v", err, result)
	}
}

// obs-fold continuation lines are still sent by older device firmware. The
// capture used to be refused as "malformed header".
func TestHTTPFoldedHeaderLine(t *testing.T) {
	response := "HTTP/1.1 200 OK\r\nX-Info: first\r\n\tsecond\r\nContent-Length: 2\r\n\r\nok"
	messages, err := (HTTP{}).Decode(replay.ServerToClient, []byte(response))
	if err != nil || len(messages) != 1 {
		t.Fatalf("decode: %v", err)
	}
	if headers := messages[0].Fields["headers"].(map[string]string); headers["x-info"] != "first second" || headers["content-length"] != "2" {
		t.Fatalf("headers=%v", headers)
	}
	result, err := replayAgainst(t, HTTP{}, 80, []capturedTurn{sent([]byte("GET /a HTTP/1.1\r\nHost: device\r\n\r\n")), received([]byte(response))},
		httpDevice(func(int, string) string { return response }))
	requireMatched(t, result, err)
}

// A capture of a refused MQTT connection replays to the same refusal. That is
// a match, not a failed replay.
func TestMQTTRefusedConnectionMatchesCapturedRefusal(t *testing.T) {
	for name, tc := range map[string]struct{ connect, refused, accepted []byte }{
		"3.1.1 not authorized": {mqttConnect("device"), []byte{0x20, 2, 0, 5}, []byte{0x20, 2, 0, 0}},
		"5 not authorized":     {mqtt5Connect("device"), []byte{0x20, 3, 0, 0x87, 0}, []byte{0x20, 3, 0, 0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := replayAgainst(t, MQTT{}, 1883, []capturedTurn{sent(tc.connect), received(tc.refused)},
				scriptedDevice(exchange{tc.connect, tc.refused}))
			requireMatched(t, result, err)

			// A broker that refuses a connection the capture shows accepted
			// still stops the replay.
			_, err = replayAgainst(t, MQTT{}, 1883, []capturedTurn{sent(tc.connect), received(tc.accepted)},
				scriptedDevice(exchange{tc.connect, tc.refused}))
			if err == nil || !strings.Contains(err.Error(), "broker rejected connection") {
				t.Fatalf("unexpected refusal was not reported: %v", err)
			}
		})
	}
}

// MQTT clients may send further packets without waiting for CONNACK (MQTT
// 3.1.1 section 3.1.4). Such a capture used to stop at "operation before
// CONNACK" after sending only CONNECT.
func TestMQTTReplaysPacketsPipelinedBehindConnect(t *testing.T) {
	connect, connack := mqttConnect("device"), []byte{0x20, 2, 0, 0}
	subscribe, suback := []byte{0x82, 6, 0, 9, 0, 1, 'a', 0}, []byte{0x90, 3, 0, 9, 0}
	disconnect := []byte{0xe0, 0}
	result, err := replayAgainst(t, MQTT{}, 1883, []capturedTurn{sent(connect, subscribe), received(connack, suback), sent(disconnect)},
		scriptedDevice(exchange{joinBytes(connect, subscribe), joinBytes(connack, suback)}, exchange{disconnect, nil}))
	requireMatched(t, result, err)
	if result.Sent != 3 || result.Received != 2 {
		t.Fatalf("sent=%d received=%d", result.Sent, result.Received)
	}
}

// A broker forwards a PUBLISH to a subscriber independently of the PUBACK it
// owes the same client, so the two can arrive in either order. The forwarded
// message used to be consumed as an extra live event when it came first, and
// the replay then timed out waiting for it.
func TestMQTTForwardedPublishMayPrecedeAcknowledgement(t *testing.T) {
	connect, connack := mqttConnect("device"), []byte{0x20, 2, 0, 0}
	subscribe, suback := []byte{0x82, 6, 0, 9, 0, 1, 'a', 0}, []byte{0x90, 3, 0, 9, 0}
	publish, puback := mqttQoS1Publish("a", 3, "v"), []byte{0x40, 2, 0, 3}
	forwarded := []byte{0x30, 4, 0, 1, 'a', 'v'}
	result, err := replayAgainst(t, MQTT{}, 1883, []capturedTurn{
		sent(connect), received(connack), sent(subscribe), received(suback), sent(publish), received(puback, forwarded),
	}, scriptedDevice(exchange{connect, connack}, exchange{subscribe, suback}, exchange{publish, joinBytes(forwarded, puback)}))
	requireMatched(t, result, err)
	if result.Received != 4 {
		t.Fatalf("received=%d, want CONNACK, SUBACK, PUBACK and the forwarded PUBLISH", result.Received)
	}

	// A PUBLISH the capture does not describe is still an extra live event.
	extra := []byte{0x30, 8, 0, 5, 'o', 't', 'h', 'e', 'r', 'v'}
	result, err = replayAgainst(t, MQTT{}, 1883, []capturedTurn{
		sent(connect), received(connack), sent(subscribe), received(suback), sent(publish), received(puback, forwarded),
	}, scriptedDevice(exchange{connect, connack}, exchange{subscribe, suback}, exchange{publish, joinBytes(extra, forwarded, puback)}))
	requireMatched(t, result, err)
}

// A refused transfer has no data session when nothing connected for it; that
// must not block the capture.
func TestFTPRefusedTransferWithoutDataSessionIsNotABlocker(t *testing.T) {
	control := &replay.Session{ID: "tcp-0", Transport: replay.TransportTCP,
		Client: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.10"), Port: 41000},
		Server: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.20"), Port: 21}}
	for i, line := range []string{
		"S:220 ready", "C:PORT 192,0,2,10,160,0", "S:200 ok", "C:RETR missing.bin", "S:550 no such file",
		"C:PASV", "S:227 Entering Passive Mode 192,0,2,20,156,65", "C:MLSD", "S:150 opening", "S:226 done",
	} {
		direction := replay.ServerToClient
		if strings.HasPrefix(line, "C:") {
			direction = replay.ClientToServer
		}
		control.Events = append(control.Events, replay.Event{PacketIndex: i * 10, At: time.Duration(i) * time.Millisecond, Direction: direction, Payload: []byte(line[2:] + "\r\n")})
	}
	data := &replay.Session{ID: "tcp-1", Transport: replay.TransportTCP,
		Client: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.10"), Port: 42000},
		Server: replay.Endpoint{IP: netip.MustParseAddr("192.0.2.20"), Port: 40001},
		Events: []replay.Event{{PacketIndex: 65, Direction: replay.ServerToClient, Payload: []byte("listing\r\n")}}}
	groups := (FTP{}).DiscoverGroups(&replay.Trace{Sessions: []*replay.Session{control, data}})
	if len(groups) != 1 || len(groups[0].Blockers) != 0 || len(groups[0].RelatedSessionIDs) != 1 || groups[0].RelatedSessionIDs[0] != "tcp-1" {
		t.Fatalf("groups=%+v", groups)
	}
}

// A capture that addressed the device by IP carries that address in Host. A
// device that checks Host, or compares Origin with it, refused the replayed
// request once it ran at a different address.
func TestHTTPHostFollowsTheLiveTarget(t *testing.T) {
	request := "POST /apply HTTP/1.1\r\nHost: 192.0.2.20\r\nOrigin: http://192.0.2.20\r\nReferer: http://192.0.2.20/setup?tab=1\r\nContent-Length: 0\r\n\r\n"
	var head string
	result, err := replayAgainst(t, HTTP{}, 80, []capturedTurn{sent([]byte(request)), received([]byte(httpOK))},
		httpDevice(func(_ int, got string) string {
			head = got
			if !strings.Contains(got, "Host: 127.0.0.1\r\n") {
				return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
			}
			return httpOK
		}))
	requireMatched(t, result, err)
	for _, want := range []string{"Host: 127.0.0.1\r\n", "Origin: http://127.0.0.1\r\n", "Referer: http://127.0.0.1/setup?tab=1\r\n"} {
		if !strings.Contains(head, want) {
			t.Fatalf("request head lacks %q:\n%s", want, head)
		}
	}

	prepare := func(raw string, variables map[string]string) string {
		t.Helper()
		state := replay.NewRuntimeState(variables)
		state.Protocol[replay.CapturedServerKey] = netip.MustParseAddrPort("192.0.2.20:8080")
		state.Protocol[replay.LiveServerKey] = netip.MustParseAddrPort("10.0.0.9:8080")
		messages, err := (HTTP{}).Decode(replay.ClientToServer, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		out, err := (HTTP{}).Prepare(replay.ClientToServer, messages[0], state)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if out := prepare("GET / HTTP/1.1\r\nHost: 192.0.2.20:8080\r\n\r\n", nil); !strings.Contains(out, "Host: 10.0.0.9:8080\r\n") {
		t.Fatalf("explicit port was not kept: %q", out)
	}
	// A name selects a virtual host; another address is another server.
	for _, host := range []string{"device.example", "192.0.2.99", "192.0.2.20:9000"} {
		raw := "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		if out := prepare(raw, nil); out != raw {
			t.Fatalf("Host %s must be sent as captured: %q", host, out)
		}
	}
	if out := prepare("GET / HTTP/1.1\r\nHost: 192.0.2.20:8080\r\n\r\n", map[string]string{"http.host": "192.0.2.20:8080"}); !strings.Contains(out, "Host: 192.0.2.20:8080\r\n") {
		t.Fatalf("-set http.host must win: %q", out)
	}
}

// dig and most resolvers send an EDNS COOKIE, and the server answers with a
// server cookie built from a timestamp. Two otherwise identical answers used
// to be reported as "record data differs".
func TestDNSServerCookieDoesNotMakeAnswersDiffer(t *testing.T) {
	answer := func(address byte, serverCookie ...byte) replay.Message {
		raw := dnsQuery("device.example", 7)
		binary.BigEndian.PutUint16(raw[2:4], 0x8180)
		binary.BigEndian.PutUint16(raw[6:8], 1)   // ANCOUNT
		binary.BigEndian.PutUint16(raw[10:12], 1) // ARCOUNT
		raw = append(raw, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, address)
		cookie := append([]byte{1, 2, 3, 4, 5, 6, 7, 8}, serverCookie...)
		raw = append(raw, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0)
		raw = binary.BigEndian.AppendUint16(raw, uint16(4+len(cookie)))
		raw = append(raw, 0, 10)
		raw = binary.BigEndian.AppendUint16(raw, uint16(len(cookie)))
		raw = append(raw, cookie...)
		messages, err := (DNS{Transport: replay.TransportUDP}).Decode(replay.ServerToClient, raw)
		if err != nil || len(messages) != 1 {
			t.Fatalf("decode: %v", err)
		}
		return messages[0]
	}
	a := DNS{Transport: replay.TransportUDP}
	captured := answer(1, 1, 0, 0, 0, 0x65, 0x00, 0x00, 0x01, 9, 9, 9, 9, 9, 9, 9, 9)
	live := answer(1, 1, 0, 0, 0, 0x66, 0x11, 0x22, 0x33, 4, 4, 4, 4, 4, 4, 4, 4)
	if diffs := a.Compare(captured, live, replay.VerifyLenient); len(diffs) != 0 {
		t.Fatalf("server cookie reported as a difference: %+v", diffs)
	}
	if diffs := a.Compare(captured, answer(2, 1, 0, 0, 0, 0x66, 0x11, 0x22, 0x33, 4, 4, 4, 4, 4, 4, 4, 4), replay.VerifyLenient); len(diffs) == 0 {
		t.Fatal("a different address record must still be reported")
	}
	if diffs := a.Compare(captured, live, replay.VerifyStrict); len(diffs) == 0 {
		t.Fatal("strict comparison stays byte-exact")
	}
}
