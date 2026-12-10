package tlsreplay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"hash"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/crypto/chacha20poly1305"
)

// The sessions below are sealed by this file's own record writers, following
// RFC 5246, RFC 7366, RFC 7905 and RFC 8446 directly, so that suites and
// record-layer events crypto/tls cannot be made to produce are still covered.

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func syntheticClientHello(random []byte, suite uint16, extensions ...[]byte) []byte {
	body := append([]byte{3, 3}, random...)
	body = append(body, 0, 0, 2, byte(suite>>8), byte(suite), 1, 0)
	var exts []byte
	for _, extension := range extensions {
		exts = append(exts, extension...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	return helloStream(append(body, exts...))
}

func syntheticServerHello(version uint16, random []byte, suite uint16, extensions ...[]byte) []byte {
	body := append([]byte{byte(version >> 8), byte(version)}, random...)
	body = append(body, 0, byte(suite>>8), byte(suite), 0)
	var exts []byte
	for _, extension := range extensions {
		exts = append(exts, extension...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	return tlsRecordForTest(22, append([]byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...))
}

func plaintexts(messages []AppMessage, role AppRole) []string {
	var out []string
	for _, message := range messages {
		if message.Role == role {
			out = append(out, string(message.Data))
		}
	}
	return out
}

func decryptSynthetic(t *testing.T, c2s, s2c []byte, keylog string) ([]AppMessage, error) {
	t.Helper()
	keys, err := ParseKeyLog(strings.NewReader(keylog))
	if err != nil {
		t.Fatal(err)
	}
	return NewDecryptor(keys).DecryptFlow(c2s, s2c)
}

// --- TLS 1.2 ---

type sealer12 struct {
	sp           suiteParams
	etm          bool
	mac, key, iv []byte
	seq          uint64
}

func (s *sealer12) seal(t *testing.T, typ byte, plaintext []byte) []byte {
	t.Helper()
	header := func(length int) []byte {
		b := make([]byte, 13)
		binary.BigEndian.PutUint64(b, s.seq)
		b[8], b[9], b[10] = typ, 3, 3
		binary.BigEndian.PutUint16(b[11:], uint16(length))
		return b
	}
	var body []byte
	switch {
	case s.sp.macLen > 0:
		newMAC := map[int]func() hash.Hash{20: sha1.New, 32: sha256.New, 48: sha512.New384}[s.sp.macLen]
		block, err := aes.NewCipher(s.key)
		if err != nil {
			t.Fatal(err)
		}
		data := append([]byte(nil), plaintext...)
		if !s.etm {
			h := hmac.New(newMAC, s.mac)
			h.Write(header(len(plaintext)))
			h.Write(plaintext)
			data = h.Sum(data)
		}
		padding := aes.BlockSize - len(data)%aes.BlockSize
		data = append(data, bytes.Repeat([]byte{byte(padding - 1)}, padding)...)
		iv := randomBytes(t, aes.BlockSize)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
		body = append(iv, data...)
		if s.etm {
			h := hmac.New(newMAC, s.mac)
			h.Write(header(len(body)))
			h.Write(body)
			body = h.Sum(body)
		}
	case s.sp.chacha:
		aead, err := chacha20poly1305.New(s.key)
		if err != nil {
			t.Fatal(err)
		}
		nonce := append([]byte(nil), s.iv...)
		for i := 0; i < 8; i++ {
			nonce[4+i] ^= byte(s.seq >> (56 - 8*i))
		}
		body = aead.Seal(nil, nonce, plaintext, header(len(plaintext)))
	default:
		block, err := aes.NewCipher(s.key)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		explicit := randomBytes(t, 8) // the explicit nonce need not equal the sequence number
		body = append(explicit, aead.Seal(nil, append(append([]byte(nil), s.iv...), explicit...), plaintext, header(len(plaintext)))...)
	}
	s.seq++
	return tlsRecordForTest(typ, body)
}

// synthetic12 builds a full TLS 1.2 exchange: two client requests, one server
// reply, Finished messages and closing alerts in both directions.
func synthetic12(t *testing.T, version, suite uint16, etm bool) (c2s, s2c []byte, keylog string) {
	t.Helper()
	sp := cipherSuites[suite]
	master, clientRandom, serverRandom := randomBytes(t, 48), randomBytes(t, 32), randomBytes(t, 32)
	ivLen := 4
	if sp.chacha {
		ivLen = 12
	} else if sp.macLen > 0 {
		ivLen = 0
	}
	newHash, _ := hashForSuite(sp.sha384)
	block := prf12(newHash, master, "key expansion", append(append([]byte(nil), serverRandom...), clientRandom...), 2*(sp.macLen+sp.keyLen+ivLen))
	client, server := &sealer12{sp: sp, etm: etm}, &sealer12{sp: sp, etm: etm}
	for _, part := range []struct {
		n        int
		c2s, s2c *[]byte
	}{{sp.macLen, &client.mac, &server.mac}, {sp.keyLen, &client.key, &server.key}, {ivLen, &client.iv, &server.iv}} {
		*part.c2s, *part.s2c, block = block[:part.n], block[part.n:2*part.n], block[2*part.n:]
	}
	var serverExtensions [][]byte
	if etm {
		serverExtensions = append(serverExtensions, helloExtension(22, nil))
	}
	c2s = syntheticClientHello(clientRandom, suite)
	c2s = append(c2s, tlsRecordForTest(20, []byte{1})...)
	c2s = append(c2s, client.seal(t, 22, append([]byte{20, 0, 0, 12}, randomBytes(t, 12)...))...)
	c2s = append(c2s, client.seal(t, 23, []byte("req-1"))...)
	c2s = append(c2s, client.seal(t, 23, []byte("req-2 is longer than one AES block"))...)
	c2s = append(c2s, client.seal(t, 21, []byte{1, 0})...)
	s2c = syntheticServerHello(version, serverRandom, suite, serverExtensions...)
	s2c = append(s2c, tlsRecordForTest(22, []byte{14, 0, 0, 0})...) // ServerHelloDone
	s2c = append(s2c, tlsRecordForTest(20, []byte{1})...)
	s2c = append(s2c, server.seal(t, 22, append([]byte{20, 0, 0, 12}, randomBytes(t, 12)...))...)
	s2c = append(s2c, server.seal(t, 23, []byte("resp-1"))...)
	s2c = append(s2c, server.seal(t, 21, []byte{1, 0})...)
	return c2s, s2c, fmt.Sprintf("CLIENT_RANDOM %x %x\n", clientRandom, master)
}

func TestDecryptEveryTLS12Suite(t *testing.T) {
	for suite, sp := range cipherSuites {
		if sp.isTLS13 {
			continue
		}
		for _, etm := range []bool{false, true} {
			if etm && sp.macLen == 0 {
				continue // encrypt-then-MAC only changes CBC records
			}
			t.Run(fmt.Sprintf("0x%04x/etm=%v", suite, etm), func(t *testing.T) {
				// A server may acknowledge encrypt_then_mac only for CBC suites.
				c2s, s2c, keylog := synthetic12(t, tls.VersionTLS12, suite, etm)
				pristine := append([]byte(nil), c2s...)
				messages, err := decryptSynthetic(t, c2s, s2c, keylog)
				if err != nil {
					t.Fatal(err)
				}
				if got := plaintexts(messages, FromClient); !reflect.DeepEqual(got, []string{"req-1", "req-2 is longer than one AES block"}) {
					t.Fatalf("client plaintext=%q", got)
				}
				if got := plaintexts(messages, FromServer); !reflect.DeepEqual(got, []string{"resp-1"}) {
					t.Fatalf("server plaintext=%q", got)
				}
				if !bytes.Equal(c2s, pristine) {
					t.Fatal("decryption modified the captured stream")
				}
				// A corrupted record must fail authentication, never yield plaintext.
				s2c[len(s2c)-40] ^= 0x01
				if _, err := decryptSynthetic(t, c2s, s2c, keylog); err == nil || !strings.Contains(err.Error(), "auth failed") {
					t.Fatalf("tampered record error=%v", err)
				}
			})
		}
	}
}

func TestDecryptRefusesOldProtocolVersionClearly(t *testing.T) {
	// TLS 1.0 shares suite 0x002f with TLS 1.2 but derives keys differently.
	c2s, s2c, keylog := synthetic12(t, tls.VersionTLS10, 0x002F, false)
	if _, err := decryptSynthetic(t, c2s, s2c, keylog); err == nil || !strings.Contains(err.Error(), "negotiated TLS 1.0") {
		t.Fatalf("TLS 1.0 session error=%v", err)
	}
}

func TestDecryptReportsTLS12Renegotiation(t *testing.T) {
	c2s, s2c, keylog := synthetic12(t, tls.VersionTLS12, 0xC02F, false)
	c2s = append(c2s, tlsRecordForTest(20, randomBytes(t, 25))...) // second, now encrypted, ChangeCipherSpec
	c2s = append(c2s, tlsRecordForTest(23, randomBytes(t, 40))...)
	if _, err := decryptSynthetic(t, c2s, s2c, keylog); err == nil || !strings.Contains(err.Error(), "renegotiates") {
		t.Fatalf("renegotiated session error=%v", err)
	}
}

func TestUnsupportedSuiteErrorNamesTheSuite(t *testing.T) {
	c2s, s2c, keylog := synthetic12(t, tls.VersionTLS12, 0xC02F, false)
	random := randomBytes(t, 32)
	s2c = syntheticServerHello(tls.VersionTLS12, random, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA)
	_, err := decryptSynthetic(t, c2s, s2c, keylog)
	if err == nil || !strings.Contains(err.Error(), "unsupported cipher suite 0x000a (TLS_RSA_WITH_3DES_EDE_CBC_SHA) for TLS 1.2") {
		t.Fatalf("unsupported suite error=%v", err)
	}
}

// --- TLS 1.3 ---

func expandLabel13(t *testing.T, newHash func() hash.Hash, secret []byte, label string, length int) []byte {
	t.Helper()
	info := []byte{byte(length >> 8), byte(length), byte(len("tls13 " + label))}
	info = append(append(info, "tls13 "+label...), 0)
	out, err := hkdf.Expand(newHash, secret, string(info), length)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type sealer13 struct {
	sp      suiteParams
	newHash func() hash.Hash
	secret  []byte
	seq     uint64
}

func newSealer13(t *testing.T, suite uint16) *sealer13 {
	sp := cipherSuites[suite]
	newHash, size := hashForSuite(sp.sha384)
	return &sealer13{sp: sp, newHash: newHash, secret: randomBytes(t, size)}
}

func (s *sealer13) seal(t *testing.T, innerType byte, plaintext []byte, padding int) []byte {
	t.Helper()
	key := expandLabel13(t, s.newHash, s.secret, "key", s.sp.keyLen)
	nonce := expandLabel13(t, s.newHash, s.secret, "iv", 12)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= byte(s.seq >> (56 - 8*i))
	}
	var aead cipher.AEAD
	var err error
	if s.sp.chacha {
		aead, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	inner := append(append(append([]byte(nil), plaintext...), innerType), make([]byte, padding)...)
	length := len(inner) + aead.Overhead()
	s.seq++
	return tlsRecordForTest(23, aead.Seal(nil, nonce, inner, []byte{23, 3, 3, byte(length >> 8), byte(length)}))
}

// update applies a KeyUpdate to this direction (RFC 8446 §7.2).
func (s *sealer13) update(t *testing.T) {
	s.secret = expandLabel13(t, s.newHash, s.secret, "traffic upd", len(s.secret))
	s.seq = 0
}

// synthetic13 builds a TLS 1.3 exchange with post-handshake messages and a key
// update in each direction. early is "", "accepted", "rejected" or "unlogged".
func synthetic13(t *testing.T, suite uint16, early string) (c2s, s2c []byte, keylog string) {
	t.Helper()
	clientRandom, serverRandom := randomBytes(t, 32), randomBytes(t, 32)
	clientHS, serverHS, clientApp, serverApp, clientEarly := newSealer13(t, suite), newSealer13(t, suite), newSealer13(t, suite), newSealer13(t, suite), newSealer13(t, suite)
	keylog = fmt.Sprintf("CLIENT_HANDSHAKE_TRAFFIC_SECRET %x %x\nSERVER_HANDSHAKE_TRAFFIC_SECRET %x %x\nCLIENT_TRAFFIC_SECRET_0 %x %x\nSERVER_TRAFFIC_SECRET_0 %x %x\n",
		clientRandom, clientHS.secret, clientRandom, serverHS.secret, clientRandom, clientApp.secret, clientRandom, serverApp.secret)
	clientExtensions := [][]byte{helloExtension(43, []byte{2, 3, 4})}
	if early != "" {
		clientExtensions = append(clientExtensions, helloExtension(42, nil))
		if early != "unlogged" {
			keylog += fmt.Sprintf("CLIENT_EARLY_TRAFFIC_SECRET %x %x\n", clientRandom, clientEarly.secret)
		}
	}
	finished := append([]byte{20, 0, 0, 32}, randomBytes(t, 32)...)
	keyUpdate := []byte{24, 0, 0, 1, 0}

	c2s = syntheticClientHello(clientRandom, suite, clientExtensions...)
	c2s = append(c2s, tlsRecordForTest(20, []byte{1})...) // middlebox-compatibility CCS
	if early != "" {
		c2s = append(c2s, clientEarly.seal(t, 23, []byte("early-req"), 0)...)
		if early == "accepted" {
			c2s = append(c2s, clientEarly.seal(t, 22, []byte{5, 0, 0, 0}, 0)...) // EndOfEarlyData
		}
	}
	c2s = append(c2s, clientHS.seal(t, 22, finished, 0)...)
	c2s = append(c2s, clientApp.seal(t, 23, []byte("req-1"), 7)...)
	c2s = append(c2s, clientApp.seal(t, 22, keyUpdate, 0)...)
	clientApp.update(t)
	c2s = append(c2s, clientApp.seal(t, 23, []byte("req-2"), 0)...)
	c2s = append(c2s, clientApp.seal(t, 21, []byte{1, 0}, 0)...)

	s2c = syntheticServerHello(tls.VersionTLS12, serverRandom, suite, helloExtension(43, []byte{3, 4}))
	s2c = append(s2c, tlsRecordForTest(20, []byte{1})...)
	s2c = append(s2c, serverHS.seal(t, 22, []byte{8, 0, 0, 2, 0, 0}, 0)...) // EncryptedExtensions
	s2c = append(s2c, serverHS.seal(t, 22, finished, 3)...)
	s2c = append(s2c, serverApp.seal(t, 22, []byte{4, 0, 0, 1, 0}, 0)...) // a NewSessionTicket stand-in
	s2c = append(s2c, serverApp.seal(t, 23, []byte("resp-1"), 0)...)
	// A handshake message may be split across records; it still ends its epoch.
	s2c = append(s2c, serverApp.seal(t, 22, keyUpdate[:3], 0)...)
	s2c = append(s2c, serverApp.seal(t, 22, keyUpdate[3:], 0)...)
	serverApp.update(t)
	s2c = append(s2c, serverApp.seal(t, 23, []byte("resp-2"), 0)...)
	s2c = append(s2c, serverApp.seal(t, 22, keyUpdate, 0)...)
	serverApp.update(t)
	s2c = append(s2c, serverApp.seal(t, 23, []byte("resp-3"), 0)...)
	s2c = append(s2c, serverApp.seal(t, 21, []byte{1, 0}, 0)...)
	return c2s, s2c, keylog
}

func TestDecryptTLS13EverySuiteAcrossKeyUpdates(t *testing.T) {
	for _, suite := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256} {
		t.Run(tls.CipherSuiteName(suite), func(t *testing.T) {
			c2s, s2c, keylog := synthetic13(t, suite, "")
			messages, err := decryptSynthetic(t, c2s, s2c, keylog)
			if err != nil {
				t.Fatal(err)
			}
			if got := plaintexts(messages, FromClient); !reflect.DeepEqual(got, []string{"req-1", "req-2"}) {
				t.Fatalf("client plaintext=%q", got)
			}
			if got := plaintexts(messages, FromServer); !reflect.DeepEqual(got, []string{"resp-1", "resp-2", "resp-3"}) {
				t.Fatalf("server plaintext=%q", got)
			}
		})
	}
}

func TestDecryptTLS13EarlyData(t *testing.T) {
	for _, test := range []struct {
		early string
		want  []string
	}{
		{"accepted", []string{"early-req", "req-1", "req-2"}},
		// Rejected 0-RTT data never reached the application: replaying it
		// would send a request the recorded server did not act on.
		{"rejected", []string{"req-1", "req-2"}},
	} {
		t.Run(test.early, func(t *testing.T) {
			c2s, s2c, keylog := synthetic13(t, tls.TLS_AES_128_GCM_SHA256, test.early)
			messages, err := decryptSynthetic(t, c2s, s2c, keylog)
			if err != nil {
				t.Fatal(err)
			}
			if got := plaintexts(messages, FromClient); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("client plaintext=%q, want %q", got, test.want)
			}
		})
	}
	c2s, s2c, keylog := synthetic13(t, tls.TLS_AES_128_GCM_SHA256, "unlogged")
	if _, err := decryptSynthetic(t, c2s, s2c, keylog); err == nil || !strings.Contains(err.Error(), "CLIENT_EARLY_TRAFFIC_SECRET") {
		t.Fatalf("early data without its secret: %v", err)
	}
}

func TestDecryptTLS13NamesMissingHandshakeSecret(t *testing.T) {
	c2s, s2c, keylog := synthetic13(t, tls.TLS_AES_128_GCM_SHA256, "")
	var kept []string
	for _, line := range strings.SplitAfter(keylog, "\n") {
		if !strings.HasPrefix(line, "SERVER_HANDSHAKE_TRAFFIC_SECRET") {
			kept = append(kept, line)
		}
	}
	if _, err := decryptSynthetic(t, c2s, s2c, strings.Join(kept, "")); err == nil || !strings.Contains(err.Error(), "no SERVER_HANDSHAKE_TRAFFIC_SECRET") {
		t.Fatalf("missing handshake secret error=%v", err)
	}
}

func TestFilterClientRandomsKeepsEarlyDataSecret(t *testing.T) {
	c2s, s2c, keylog := synthetic13(t, tls.TLS_AES_128_GCM_SHA256, "accepted")
	keys, err := ParseKeyLogStrict([]byte(keylog + "EXPORTER_SECRET " + keylog[len("CLIENT_HANDSHAKE_TRAFFIC_SECRET "):strings.Index(keylog, "\n")] + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	hello, err := ParseClientHello(c2s)
	if err != nil {
		t.Fatal(err)
	}
	embedded, count := keys.FilterClientRandoms(map[string]bool{hello.RandomSHA256: true})
	if count != 1 || bytes.Contains(embedded, []byte("EXPORTER_SECRET")) {
		t.Fatalf("filtered sessions=%d", count)
	}
	messages, err := decryptSynthetic(t, c2s, s2c, string(embedded))
	if err != nil {
		t.Fatalf("embedded secrets no longer decrypt the 0-RTT session: %v", err)
	}
	if got := plaintexts(messages, FromClient); !reflect.DeepEqual(got, []string{"early-req", "req-1", "req-2"}) {
		t.Fatalf("client plaintext=%q", got)
	}
}

// --- key log text encodings ---

func TestKeyLogByteOrderMarkAndUTF16(t *testing.T) {
	c2s, s2c, keylog := synthetic12(t, tls.VersionTLS12, 0xC02F, false)
	windows := strings.ReplaceAll("# exported by the client\n"+keylog, "\n", "\r\n")
	utf16le := []byte{0xFF, 0xFE}
	utf16be := []byte{0xFE, 0xFF}
	for _, unit := range utf16.Encode([]rune(windows)) {
		utf16le = append(utf16le, byte(unit), byte(unit>>8))
		utf16be = append(utf16be, byte(unit>>8), byte(unit))
	}
	for name, data := range map[string][]byte{
		"utf8-bom":            append([]byte{0xEF, 0xBB, 0xBF}, keylog...), // the secret is on the first line
		"utf16le-powershell":  utf16le,
		"utf16be":             utf16be,
		"plain-crlf-comments": []byte(windows),
	} {
		t.Run(name, func(t *testing.T) {
			for mode, parse := range map[string]func() (*KeyLog, error){
				"lenient": func() (*KeyLog, error) { return ParseKeyLog(bytes.NewReader(data)) },
				"strict":  func() (*KeyLog, error) { return ParseKeyLogStrict(data) },
			} {
				keys, err := parse()
				if err != nil {
					t.Fatalf("%s: %v", mode, err)
				}
				messages, err := NewDecryptor(keys).DecryptFlow(c2s, s2c)
				if err != nil || len(messages) != 3 {
					t.Fatalf("%s: messages=%d err=%v", mode, len(messages), err)
				}
			}
		})
	}
}

func TestParseClientHelloAcceptsUnderscoreServerName(t *testing.T) {
	// Device names such as plc_1.plant.example are not valid Internet host
	// names, but clients send them as SNI and servers route on them.
	hello, err := ParseClientHello(helloStream(helloBody(helloSNI("plc_1.plant.example"))))
	if err != nil || hello.ServerName != "plc_1.plant.example" {
		t.Fatalf("hello=%+v err=%v", hello, err)
	}
	for _, name := range []string{"bad name.example", "-lead.example", "192.0.2.1", "trailing.example."} {
		if _, err := ParseClientHello(helloStream(helloBody(helloSNI(name)))); err == nil {
			t.Fatalf("accepted invalid server name %q", name)
		}
	}
}
