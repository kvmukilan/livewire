package replay

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// slowDevice answers one four-byte request after delay.
func slowDevice(t *testing.T, delay time.Duration) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
			return
		}
		time.Sleep(delay)
		_, _ = conn.Write([]byte("pong"))
	}()
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}
}

// A device that took four seconds to answer in the capture is not hung when it
// takes as long again. The default three-second response timeout used to fail
// such a replay with "response timed out"; an explicit timeout stays a hard
// bound.
func TestDefaultResponseTimeoutAllowsRecordedResponseTime(t *testing.T) {
	session := func() *Session {
		return &Session{ID: "slow", Transport: TransportTCP, Events: []Event{
			{Direction: ClientToServer, Payload: []byte("ping")},
			{Direction: ServerToClient, Payload: []byte("pong"), At: 4 * time.Second},
		}}
	}
	result, err := RunTCPSemanticContext(context.Background(), TCPSemanticConfig{
		Session: session(), Adapter: fourByteAdapter{}, Verify: VerifyStrict, Dial: slowDevice(t, 3300*time.Millisecond),
	})
	if err != nil || !result.Completed || !result.Matched {
		t.Fatalf("recorded response time was not allowed: result=%+v err=%v", result, err)
	}

	started := time.Now()
	_, err = RunTCPSemanticContext(context.Background(), TCPSemanticConfig{
		Session: session(), Adapter: fourByteAdapter{}, Verify: VerifyStrict, Timeout: 300 * time.Millisecond, Dial: slowDevice(t, 2*time.Second),
	})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 1500*time.Millisecond {
		t.Fatalf("explicit timeout must stay a hard bound: err=%v after %s", err, time.Since(started))
	}
}
