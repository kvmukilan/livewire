package tlsreplay

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// sessionCapture is one recorded loopback TLS connection.
type sessionCapture struct {
	c2s, s2c []byte
	state    tls.ConnectionState
}

// captureSessions runs one echo-style exchange per entry of requests, each on
// its own connection against one in-process TLS server, and returns the wire
// bytes of every connection plus the client's key log. The same client config
// is reused, so a ClientSessionCache makes later connections resume.
func captureSessions(t *testing.T, server, client func(*tls.Config), requests ...string) ([]sessionCapture, []byte) {
	t.Helper()
	cert := selfSigned(t)
	scfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if server != nil {
		server(scfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan struct{})
	go func() {
		defer close(served)
		for range requests {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			sc := tls.Server(raw, scfg)
			_ = sc.SetDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 64<<10)
			total := 0
			for total == 0 || buf[total-1] != '\n' {
				n, err := sc.Read(buf[total:])
				total += n
				if err != nil {
					break
				}
			}
			_, _ = sc.Write(append([]byte("REPLY:"), buf[:total]...))
			_, _ = io.Copy(io.Discard, sc)
			_ = sc.Close()
		}
	}()
	var keylog bytes.Buffer
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	ccfg := &tls.Config{RootCAs: roots, ServerName: "localhost", KeyLogWriter: &keylog}
	if client != nil {
		client(ccfg)
	}
	var out []sessionCapture
	for _, request := range requests {
		raw, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		rc := &recordConn{Conn: raw}
		cc := tls.Client(rc, ccfg)
		_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := cc.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		if _, err := cc.Write([]byte(request + "\n")); err != nil {
			t.Fatal(err)
		}
		want := "REPLY:" + request + "\n"
		got := make([]byte, len(want))
		if _, err := io.ReadFull(cc, got); err != nil || string(got) != want {
			t.Fatalf("live reply %q: %v", got, err)
		}
		state := cc.ConnectionState()
		_ = cc.Close()
		// Drain the server's close_notify so the capture holds the whole stream.
		_, _ = io.Copy(io.Discard, rc)
		_ = raw.Close()
		rc.mu.Lock()
		out = append(out, sessionCapture{c2s: append([]byte(nil), rc.c2s.Bytes()...), s2c: append([]byte(nil), rc.s2c.Bytes()...), state: state})
		rc.mu.Unlock()
	}
	<-served
	return out, keylog.Bytes()
}

// assertDecrypts requires the captured request and reply plaintext to be
// recovered exactly, in order, from the ciphertext.
func assertDecrypts(t *testing.T, capture sessionCapture, keylog []byte, request string) {
	t.Helper()
	keys, err := ParseKeyLog(bytes.NewReader(keylog))
	if err != nil {
		t.Fatal(err)
	}
	messages, err := NewDecryptor(keys).DecryptFlow(capture.c2s, capture.s2c)
	if err != nil {
		t.Fatalf("DecryptFlow (%s, %s): %v", tls.VersionName(capture.state.Version), tls.CipherSuiteName(capture.state.CipherSuite), err)
	}
	var client, server []byte
	for _, message := range messages {
		if message.Role == FromClient {
			client = append(client, message.Data...)
		} else {
			server = append(server, message.Data...)
		}
	}
	if string(client) != request+"\n" || string(server) != "REPLY:"+request+"\n" {
		t.Fatalf("recovered client=%q server=%q", client, server)
	}
}

func only(version uint16, suites ...uint16) func(*tls.Config) {
	return func(c *tls.Config) {
		c.MinVersion, c.MaxVersion, c.CipherSuites = version, version, suites
	}
}

func TestDecryptTLS12RealSuites(t *testing.T) {
	for _, suite := range []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	} {
		t.Run(tls.CipherSuiteName(suite), func(t *testing.T) {
			captures, keylog := captureSessions(t, only(tls.VersionTLS12, suite), only(tls.VersionTLS12, suite), "read-holding-registers")
			if captures[0].state.CipherSuite != suite {
				t.Fatalf("negotiated %s", tls.CipherSuiteName(captures[0].state.CipherSuite))
			}
			assertDecrypts(t, captures[0], keylog, "read-holding-registers")
		})
	}
}

func TestDecryptLargeMessagesSpanningRecords(t *testing.T) {
	request := strings.Repeat("0123456789abcdef", 2500) // 40 kB: three records each way
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			captures, keylog := captureSessions(t, only(version), only(version), request)
			assertDecrypts(t, captures[0], keylog, request)
		})
	}
}

func TestDecryptTLS13HelloRetryRequest(t *testing.T) {
	captures, keylog := captureSessions(t,
		func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP521} },
		func(c *tls.Config) {
			// The client sends key shares only for its first preferences, so
			// a server that accepts just the last one must ask for a retry.
			c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
		},
		"after-retry")
	if !captures[0].state.HelloRetryRequest {
		t.Skip("this Go toolchain sent a key share for every offered group, so no HelloRetryRequest occurred")
	}
	assertDecrypts(t, captures[0], keylog, "after-retry")
}

func TestDecryptResumedSessions(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			captures, keylog := captureSessions(t, only(version), func(c *tls.Config) {
				c.MinVersion, c.MaxVersion = version, version
				c.ClientSessionCache = tls.NewLRUClientSessionCache(4)
			}, "first", "second")
			if !captures[1].state.DidResume {
				t.Fatal("fixture did not resume the second session")
			}
			assertDecrypts(t, captures[0], keylog, "first")
			if version == tls.VersionTLS12 && bytes.Count(keylog, []byte("CLIENT_RANDOM")) == 1 {
				// crypto/tls logs no line for a resumed TLS 1.2 connection, so
				// its client random has no secret. That cannot be decrypted, but
				// the reason must be stated rather than "no keylog entry" alone.
				keys, err := ParseKeyLog(bytes.NewReader(keylog))
				if err != nil {
					t.Fatal(err)
				}
				_, err = NewDecryptor(keys).DecryptFlow(captures[1].c2s, captures[1].s2c)
				if err == nil || !strings.Contains(err.Error(), "no keylog entry") || !strings.Contains(err.Error(), "resumes an earlier one") {
					t.Fatalf("resumed TLS 1.2 session without a logged secret: %v", err)
				}
				return
			}
			assertDecrypts(t, captures[1], keylog, "second")
		})
	}
}

func TestDecryptMutualTLSCapture(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			clientCert := selfSigned(t)
			captures, keylog := captureSessions(t, func(c *tls.Config) {
				c.MinVersion, c.MaxVersion = version, version
				c.ClientAuth = tls.RequireAnyClientCert
			}, func(c *tls.Config) {
				c.Certificates = []tls.Certificate{clientCert}
			}, "with-client-cert")
			assertDecrypts(t, captures[0], keylog, "with-client-cert")
		})
	}
}

// mutualTLSEcho serves one connection that requires a client certificate and
// echoes one request in upper case.
func mutualTLSEcho(t *testing.T, version uint16) (address string, roots *x509.CertPool) {
	t.Helper()
	cert := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version, ClientAuth: tls.RequireAnyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		if n, err := conn.Read(buf); err == nil {
			_, _ = conn.Write([]byte(strings.ToUpper(string(buf[:n]))))
		}
	}()
	roots = x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	return ln.Addr().String(), roots
}

func TestReTerminateExplainsMissingClientCertificate(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			address, roots := mutualTLSEcho(t, version)
			_, err := ReTerminate(ReTermConfig{
				Address: address, TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"},
				Script:  []AppMessage{{Role: FromClient, Data: []byte("status")}, {Role: FromServer, Data: []byte("STATUS")}},
				Timeout: 5 * time.Second, Verify: true,
			})
			// TLS 1.3 reports the rejection only after the client's handshake
			// completed, as a bare alert on the first read.
			if err == nil || !strings.Contains(err.Error(), "requested a TLS client certificate") {
				t.Fatalf("mutual-TLS rejection was not explained: %v", err)
			}
		})
	}
}

func TestReTerminatePresentsConfiguredClientCertificate(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			address, roots := mutualTLSEcho(t, version)
			result, err := ReTerminate(ReTermConfig{
				Address: address, TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{selfSigned(t)}},
				Script:  []AppMessage{{Role: FromClient, Data: []byte("status")}, {Role: FromServer, Data: []byte("STATUS")}},
				Timeout: 5 * time.Second, Verify: true,
			})
			if err != nil || result.Mismatches != 0 || len(result.Responses) != 1 {
				t.Fatalf("mutual-TLS replay result=%+v err=%v", result, err)
			}
		})
	}
}

func TestReTerminateOrdinaryFailureIsNotBlamedOnClientCertificate(t *testing.T) {
	// The server never asks for a certificate; it just hangs up.
	cert := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			buf := make([]byte, 64)
			_, _ = conn.Read(buf)
			conn.Close()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	_, err = ReTerminate(ReTermConfig{
		Address: ln.Addr().String(), TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"},
		Script:  []AppMessage{{Role: FromClient, Data: []byte("status")}, {Role: FromServer, Data: []byte("STATUS")}},
		Timeout: 5 * time.Second,
	})
	if err == nil || strings.Contains(err.Error(), "client certificate") {
		t.Fatalf("unrelated failure error=%v", err)
	}
}
