package tlsreplay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"sort"
	"strings"

	"github.com/kvmukilan/livewire/internal/replay"
	"golang.org/x/crypto/chacha20poly1305"
)

// Recovers plaintext from captured TLS records + an SSLKEYLOGFILE.
// Handles TLS 1.2 with AES-GCM, ChaCha20-Poly1305 and AES-CBC (HMAC-SHA1/
// SHA256/SHA384, with or without encrypt-then-MAC), and TLS 1.3 with AES-GCM
// or ChaCha20-Poly1305, including key updates and accepted early data.

// tlsVersion tags the record layer in use.
type tlsVersion uint8

const (
	verTLS12 tlsVersion = iota
	verTLS13
)

// suiteParams describes the record protection of a negotiated cipher suite.
type suiteParams struct {
	keyLen  int
	sha384  bool // PRF (TLS 1.2) or HKDF (TLS 1.3) hash is SHA-384, else SHA-256
	isTLS13 bool
	chacha  bool
	// macLen is nonzero for TLS 1.2 AES-CBC suites: the HMAC output size, which
	// also selects the MAC hash (20 SHA-1, 32 SHA-256, 48 SHA-384).
	macLen int
}

// Suites we understand. The key exchange never matters here: the key log
// already holds the master or traffic secrets it produced.
var cipherSuites = map[uint16]suiteParams{
	// TLS 1.2 AES-GCM.
	0xC02F: {keyLen: 16},               // ECDHE_RSA_AES_128_GCM_SHA256
	0xC02B: {keyLen: 16},               // ECDHE_ECDSA_AES_128_GCM_SHA256
	0xC030: {keyLen: 32, sha384: true}, // ECDHE_RSA_AES_256_GCM_SHA384
	0xC02C: {keyLen: 32, sha384: true}, // ECDHE_ECDSA_AES_256_GCM_SHA384
	0x009C: {keyLen: 16},               // RSA_AES_128_GCM_SHA256
	0x009D: {keyLen: 32, sha384: true}, // RSA_AES_256_GCM_SHA384
	0x009E: {keyLen: 16},               // DHE_RSA_AES_128_GCM_SHA256
	0x009F: {keyLen: 32, sha384: true}, // DHE_RSA_AES_256_GCM_SHA384
	0x00A8: {keyLen: 16},               // PSK_AES_128_GCM_SHA256
	0x00A9: {keyLen: 32, sha384: true}, // PSK_AES_256_GCM_SHA384
	// TLS 1.2 ChaCha20-Poly1305 (RFC 7905).
	0xCCA8: {keyLen: 32, chacha: true}, // ECDHE_RSA_CHACHA20_POLY1305_SHA256
	0xCCA9: {keyLen: 32, chacha: true}, // ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
	0xCCAA: {keyLen: 32, chacha: true}, // DHE_RSA_CHACHA20_POLY1305_SHA256
	0xCCAB: {keyLen: 32, chacha: true}, // PSK_CHACHA20_POLY1305_SHA256
	0xCCAC: {keyLen: 32, chacha: true}, // ECDHE_PSK_CHACHA20_POLY1305_SHA256
	// TLS 1.2 AES-CBC with HMAC-SHA1.
	0x002F: {keyLen: 16, macLen: 20}, // RSA_AES_128_CBC_SHA
	0x0035: {keyLen: 32, macLen: 20}, // RSA_AES_256_CBC_SHA
	0x0033: {keyLen: 16, macLen: 20}, // DHE_RSA_AES_128_CBC_SHA
	0x0039: {keyLen: 32, macLen: 20}, // DHE_RSA_AES_256_CBC_SHA
	0xC013: {keyLen: 16, macLen: 20}, // ECDHE_RSA_AES_128_CBC_SHA
	0xC014: {keyLen: 32, macLen: 20}, // ECDHE_RSA_AES_256_CBC_SHA
	0xC009: {keyLen: 16, macLen: 20}, // ECDHE_ECDSA_AES_128_CBC_SHA
	0xC00A: {keyLen: 32, macLen: 20}, // ECDHE_ECDSA_AES_256_CBC_SHA
	// TLS 1.2 AES-CBC with HMAC-SHA256.
	0x003C: {keyLen: 16, macLen: 32}, // RSA_AES_128_CBC_SHA256
	0x003D: {keyLen: 32, macLen: 32}, // RSA_AES_256_CBC_SHA256
	0x0067: {keyLen: 16, macLen: 32}, // DHE_RSA_AES_128_CBC_SHA256
	0x006B: {keyLen: 32, macLen: 32}, // DHE_RSA_AES_256_CBC_SHA256
	0xC027: {keyLen: 16, macLen: 32}, // ECDHE_RSA_AES_128_CBC_SHA256
	0xC023: {keyLen: 16, macLen: 32}, // ECDHE_ECDSA_AES_128_CBC_SHA256
	// TLS 1.2 AES-CBC with HMAC-SHA384 (SHA-384 PRF).
	0xC028: {keyLen: 32, macLen: 48, sha384: true}, // ECDHE_RSA_AES_256_CBC_SHA384
	0xC024: {keyLen: 32, macLen: 48, sha384: true}, // ECDHE_ECDSA_AES_256_CBC_SHA384
	// TLS 1.3.
	0x1301: {keyLen: 16, isTLS13: true},               // AES_128_GCM_SHA256
	0x1302: {keyLen: 32, sha384: true, isTLS13: true}, // AES_256_GCM_SHA384
	0x1303: {keyLen: 32, isTLS13: true, chacha: true}, // CHACHA20_POLY1305_SHA256
}

// Decryptor recovers plaintext from captured TLS records using a keylog.
type Decryptor struct {
	kl *KeyLog
}

// RecordCompletion returns the capture time at which the TLS record byte range
// [start,end) became complete in its reassembled TCP direction.
type RecordCompletion func(start, end int) (replay.CapturePoint, bool)

// NewDecryptor builds a decryptor over the parsed keylog.
func NewDecryptor(kl *KeyLog) *Decryptor { return &Decryptor{kl: kl} }

// DecryptFlow recovers the application messages from one connection's two
// reassembled record streams. Messages come back per direction, in order.
func (d *Decryptor) DecryptFlow(c2s, s2c []byte) ([]AppMessage, error) {
	return d.decryptFlow(c2s, s2c, nil, nil, false)
}

// DecryptFlowTimed decrypts both directions and restores their real capture
// chronology using TCP byte-range completion times. Unlike the legacy helper,
// it never guesses by alternation when chronology is unavailable.
func (d *Decryptor) DecryptFlowTimed(c2s, s2c []byte, clientCompletion, serverCompletion RecordCompletion) ([]AppMessage, error) {
	if clientCompletion == nil || serverCompletion == nil {
		return nil, fmt.Errorf("tlsreplay: both TCP record timelines are required")
	}
	return d.decryptFlow(c2s, s2c, clientCompletion, serverCompletion, true)
}

func (d *Decryptor) decryptFlow(c2s, s2c []byte, clientCompletion, serverCompletion RecordCompletion, timed bool) ([]AppMessage, error) {
	clientRandom, err := clientHelloRandom(c2s)
	if err != nil {
		return nil, err
	}
	hello, err := parseServerHello(s2c)
	if err != nil {
		return nil, err
	}
	if !hello.isTLS13 && hello.version != 0x0303 {
		// TLS 1.0/1.1 share suite numbers with TLS 1.2 but derive keys and
		// protect records differently; decrypting them as 1.2 would only fail
		// later with a misleading authentication error.
		return nil, fmt.Errorf("tlsreplay: the captured session negotiated %s; only TLS 1.2 and TLS 1.3 sessions can be decrypted", versionName(hello.version))
	}
	suite := hello.suite
	sp, ok := cipherSuites[suite]
	if !ok || sp.isTLS13 != hello.isTLS13 {
		name := ""
		if n := tls.CipherSuiteName(suite); !strings.HasPrefix(n, "0x") {
			name = " (" + n + ")"
		}
		return nil, fmt.Errorf("tlsreplay: unsupported cipher suite 0x%04x%s for %s; the captured records cannot be decrypted", suite, name, versionName(hello.version))
	}
	crHex := hex.EncodeToString(clientRandom)
	if !d.kl.Has(crHex) {
		if !hello.isTLS13 && abbreviatedHandshake12(s2c) {
			return nil, fmt.Errorf("tlsreplay: no keylog entry for client random %s; cannot decrypt (this TLS 1.2 session resumes an earlier one, and the recording application logged no CLIENT_RANDOM line for the resumed connection)", crHex)
		}
		return nil, fmt.Errorf("tlsreplay: no keylog entry for client random %s; cannot decrypt", crHex)
	}

	newHash, hashLen := hashForSuite(sp.sha384)
	var out []AppMessage
	if hello.isTLS13 {
		early := clientHelloOffersEarlyData(c2s)
		cli, err := d.decrypt13(c2s, crHex, "CLIENT", sp, newHash, hashLen, FromClient, clientCompletion, early)
		if err != nil {
			return nil, err
		}
		srv, err := d.decrypt13(s2c, crHex, "SERVER", sp, newHash, hashLen, FromServer, serverCompletion, false)
		if err != nil {
			return nil, err
		}
		out = append(append(out, cli...), srv...)
	} else {
		msgs, err := d.decrypt12(c2s, s2c, clientRandom, hello, sp, newHash, clientCompletion, serverCompletion)
		if err != nil {
			return nil, err
		}
		out = msgs
	}
	if timed {
		for _, message := range out {
			if !message.HasCaptureTime {
				return nil, fmt.Errorf("tlsreplay: capture chronology is incomplete for a decrypted application record")
			}
		}
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].CapturedAt != out[j].CapturedAt {
				return out[i].CapturedAt < out[j].CapturedAt
			}
			return out[i].CapturedPacket < out[j].CapturedPacket
		})
	}
	return out, nil
}

func versionName(version uint16) string {
	switch version {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	}
	return fmt.Sprintf("protocol version 0x%04x", version)
}

// abbreviatedHandshake12 reports a TLS 1.2 server flight that changes cipher
// without a ServerHelloDone: a session resumed by ID or ticket.
func abbreviatedHandshake12(s2c []byte) bool {
	records, err := parseRecords(s2c)
	if err != nil {
		return false
	}
	var handshake []byte
	for _, rec := range records {
		if rec.typ == 20 {
			for len(handshake) >= 4 {
				if handshake[0] == 14 { // ServerHelloDone
					return false
				}
				length := 4 + (int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3]))
				if length > len(handshake) {
					return false
				}
				handshake = handshake[length:]
			}
			return true
		}
		if rec.typ == 22 {
			handshake = append(handshake, rec.body...)
		}
	}
	return false
}

// clientHelloOffersEarlyData reports the early_data extension (RFC 8446
// §4.2.10) in the opening ClientHello: 0-RTT records may follow it.
func clientHelloOffersEarlyData(c2s []byte) bool {
	b, err := firstHandshake(c2s, 1)
	if err != nil || len(b) < 35 {
		return false
	}
	p := 34
	p += 1 + int(b[p]) // session_id
	if p+2 > len(b) {
		return false
	}
	p += 2 + int(binary.BigEndian.Uint16(b[p:p+2])) // cipher_suites
	if p+1 > len(b) {
		return false
	}
	p += 1 + int(b[p]) // compression_methods
	if p+2 > len(b) {
		return false
	}
	p += 2
	for p+4 <= len(b) {
		kind := binary.BigEndian.Uint16(b[p : p+2])
		p += 4 + int(binary.BigEndian.Uint16(b[p+2:p+4]))
		if kind == 42 && p <= len(b) {
			return true
		}
	}
	return false
}

func (m AppMessage) withCapturePoint(rec record, completion RecordCompletion) AppMessage {
	if completion != nil {
		if point, ok := completion(rec.start, rec.end); ok {
			m.CapturedAt, m.CapturedPacket, m.HasCaptureTime = point.At, point.PacketIndex, true
		}
	}
	return m
}

// --- TLS 1.2 ---

func (d *Decryptor) decrypt12(c2s, s2c, clientRandom []byte, hello serverHello, sp suiteParams, newHash func() hash.Hash, clientCompletion, serverCompletion RecordCompletion) ([]AppMessage, error) {
	master, ok := d.kl.Secret(hex.EncodeToString(clientRandom), "CLIENT_RANDOM")
	if !ok || len(master) != 48 {
		return nil, fmt.Errorf("tlsreplay: TLS 1.2 needs a 48-byte CLIENT_RANDOM master secret in the keylog")
	}
	// key_block = PRF(master, "key expansion", server_random + client_random),
	// cut into client/server MAC keys, then keys, then implicit IVs (RFC 5246
	// §6.3). AEAD suites have no MAC key; TLS 1.2 CBC has no implicit IV.
	ivLen := 4 // AES-GCM salt
	if sp.chacha {
		ivLen = 12
	} else if sp.macLen > 0 {
		ivLen = 0
	}
	seed := append(append([]byte{}, hello.random...), clientRandom...)
	kb := prf12(newHash, master, "key expansion", seed, 2*(sp.macLen+sp.keyLen+ivLen))
	take := func(n int) (client, server []byte) {
		client, server = kb[:n], kb[n:2*n]
		kb = kb[2*n:]
		return client, server
	}
	cliMAC, srvMAC := take(sp.macLen)
	cliKey, srvKey := take(sp.keyLen)
	cliIV, srvIV := take(ivLen)

	cliOpen, err := newOpener12(sp, hello.encryptThenMAC, cliMAC, cliKey, cliIV)
	if err != nil {
		return nil, err
	}
	srvOpen, err := newOpener12(sp, hello.encryptThenMAC, srvMAC, srvKey, srvIV)
	if err != nil {
		return nil, err
	}
	cli, err := decrypt12Dir(c2s, cliOpen, FromClient, clientCompletion)
	if err != nil {
		return nil, err
	}
	srv, err := decrypt12Dir(s2c, srvOpen, FromServer, serverCompletion)
	if err != nil {
		return nil, err
	}
	return append(cli, srv...), nil
}

// opener12 authenticates and decrypts one protected TLS 1.2 record.
type opener12 func(seq uint64, rec record) ([]byte, error)

// additionalData12 is the TLS 1.2 MAC/AEAD header: seq, type, version, length.
func additionalData12(seq uint64, rec record, length int) []byte {
	aad := make([]byte, 13)
	binary.BigEndian.PutUint64(aad[0:8], seq)
	aad[8] = rec.typ
	binary.BigEndian.PutUint16(aad[9:11], rec.ver)
	binary.BigEndian.PutUint16(aad[11:13], uint16(length))
	return aad
}

func newOpener12(sp suiteParams, encryptThenMAC bool, macKey, key, implicitIV []byte) (opener12, error) {
	if sp.macLen > 0 {
		return newCBCOpener12(sp, encryptThenMAC, macKey, key)
	}
	if sp.chacha {
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		return func(seq uint64, rec record) ([]byte, error) {
			if len(rec.body) < aead.Overhead() {
				return nil, fmt.Errorf("short ChaCha20-Poly1305 record")
			}
			// RFC 7905: no explicit nonce; the sequence number is XORed into the IV.
			return aead.Open(nil, tls13Nonce(implicitIV, seq), rec.body, additionalData12(seq, rec, len(rec.body)-aead.Overhead()))
		}, nil
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return func(seq uint64, rec record) ([]byte, error) {
		if len(rec.body) < 8+16 {
			return nil, fmt.Errorf("short AES-GCM record")
		}
		nonce := append(append([]byte{}, implicitIV...), rec.body[:8]...) // 4 implicit + 8 explicit
		ct := rec.body[8:]
		return aead.Open(nil, nonce, ct, additionalData12(seq, rec, len(ct)-16))
	}, nil
}

// newCBCOpener12 handles TLS 1.2 AES-CBC records: an explicit per-record IV,
// then either MAC-then-encrypt (RFC 5246 §6.2.3.2) or, when both peers
// negotiated it, encrypt-then-MAC (RFC 7366). The capture is decrypted offline
// from the operator's own secrets, so constant-time checks are not needed.
func newCBCOpener12(sp suiteParams, encryptThenMAC bool, macKey, key []byte) (opener12, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	newMAC := sha1.New
	switch sp.macLen {
	case 32:
		newMAC = sha256.New
	case 48:
		newMAC = sha512.New384
	}
	const blockSize = aes.BlockSize
	mac := func(seq uint64, rec record, data []byte) []byte {
		h := hmac.New(newMAC, macKey)
		h.Write(additionalData12(seq, rec, len(data)))
		h.Write(data)
		return h.Sum(nil)
	}
	unpad := func(plain []byte) ([]byte, error) {
		padding := int(plain[len(plain)-1]) + 1
		if padding > len(plain) {
			return nil, fmt.Errorf("invalid CBC padding")
		}
		for _, b := range plain[len(plain)-padding:] {
			if int(b) != padding-1 {
				return nil, fmt.Errorf("invalid CBC padding")
			}
		}
		return plain[:len(plain)-padding], nil
	}
	return func(seq uint64, rec record) ([]byte, error) {
		body := rec.body
		if encryptThenMAC {
			if len(body) < sp.macLen {
				return nil, fmt.Errorf("short AES-CBC record")
			}
			if !hmac.Equal(mac(seq, rec, body[:len(body)-sp.macLen]), body[len(body)-sp.macLen:]) {
				return nil, fmt.Errorf("record MAC mismatch")
			}
			body = body[:len(body)-sp.macLen]
		}
		if len(body) < 2*blockSize || len(body)%blockSize != 0 {
			return nil, fmt.Errorf("short or misaligned AES-CBC record")
		}
		plain := make([]byte, len(body)-blockSize) // never decrypt in place: body aliases the capture
		cipher.NewCBCDecrypter(block, body[:blockSize]).CryptBlocks(plain, body[blockSize:])
		plain, err := unpad(plain)
		if err != nil || encryptThenMAC {
			return plain, err
		}
		if len(plain) < sp.macLen {
			return nil, fmt.Errorf("record MAC mismatch")
		}
		content := plain[:len(plain)-sp.macLen]
		if !hmac.Equal(mac(seq, rec, content), plain[len(content):]) {
			return nil, fmt.Errorf("record MAC mismatch")
		}
		return content, nil
	}, nil
}

// decrypt12Dir decrypts one direction of a TLS 1.2 stream. The seq number
// starts at 0 after ChangeCipherSpec; app_data records are returned, the
// encrypted Finished and alerts are counted but dropped.
func decrypt12Dir(stream []byte, open opener12, role AppRole, completion RecordCompletion) ([]AppMessage, error) {
	var out []AppMessage
	var seq uint64
	encrypting := false
	records, err := parseRecords(stream)
	if err != nil {
		return nil, err
	}
	for _, rec := range records {
		if rec.typ == 20 { // ChangeCipherSpec: everything after is encrypted
			if encrypting {
				// A second key change is a renegotiated handshake with new
				// randoms and a new master secret; continuing with the first
				// keys would only report a baffling authentication failure.
				return nil, fmt.Errorf("tlsreplay: the captured TLS 1.2 session renegotiates its keys, which cannot be decrypted")
			}
			encrypting = true
			continue
		}
		if !encrypting {
			continue // plaintext handshake (ClientHello/ServerHello/...)
		}
		pt, err := open(seq, rec)
		if err != nil {
			return nil, fmt.Errorf("tlsreplay: TLS 1.2 record %d auth failed: %w", seq, err)
		}
		seq++
		if rec.typ == 23 && len(pt) > 0 {
			out = append(out, AppMessage{Role: role, Data: pt}.withCapturePoint(rec, completion))
		}
	}
	return out, nil
}

// --- TLS 1.3 ---

// keys13 is one TLS 1.3 traffic-secret epoch of one direction.
type keys13 struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func (k *keys13) open(rec record) ([]byte, uint8, bool) {
	if k == nil {
		return nil, 0, false
	}
	pt, innerType, ok := tryOpen13(k.aead, k.iv, k.seq, rec)
	if ok {
		k.seq++
	}
	return pt, innerType, ok
}

func newKeys13(secret []byte, sp suiteParams, newHash func() hash.Hash) (*keys13, error) {
	aead, iv, err := tls13KeyIV(secret, sp, newHash)
	if err != nil {
		return nil, err
	}
	return &keys13{aead: aead, iv: iv}, nil
}

func (d *Decryptor) decrypt13(stream []byte, crHex, side string, sp suiteParams, newHash func() hash.Hash, hashLen int, role AppRole, completion RecordCompletion, earlyDataOffered bool) ([]AppMessage, error) {
	appSecret, ok := d.kl.Secret(crHex, side+"_TRAFFIC_SECRET_0")
	if !ok {
		return nil, fmt.Errorf("tlsreplay: keylog missing %s_TRAFFIC_SECRET_0", side)
	}
	app, err := newKeys13(appSecret, sp, newHash)
	if err != nil {
		return nil, err
	}
	var handshake, early *keys13
	if secret, ok := d.kl.Secret(crHex, side+"_HANDSHAKE_TRAFFIC_SECRET"); ok {
		if handshake, err = newKeys13(secret, sp, newHash); err != nil {
			return nil, err
		}
	}
	if secret, ok := d.kl.Secret(crHex, "CLIENT_EARLY_TRAFFIC_SECRET"); ok && role == FromClient {
		if early, err = newKeys13(secret, sp, newHash); err != nil {
			return nil, err
		}
	}

	var out []AppMessage
	var postHandshake []byte // handshake messages protected by the application keys
	earlyMessages, earlyAccepted, pastEarly := 0, false, false
	records, err := parseRecords(stream)
	if err != nil {
		return nil, err
	}
	for _, rec := range records {
		if rec.typ != 23 { // pre-encryption plaintext handshake records
			continue
		}
		// Try the app secret first; a wrong key fails AEAD auth, so trial is safe.
		// Handshake-phase records fall through to the hs secret.
		if pt, innerType, ok := app.open(rec); ok {
			pastEarly = true
			switch {
			case innerType == 23 && len(pt) > 0:
				out = append(out, AppMessage{Role: role, Data: pt}.withCapturePoint(rec, completion))
			case innerType == 22:
				// Post-handshake messages (NewSessionTicket, KeyUpdate, ...). A
				// KeyUpdate moves this direction to the next traffic secret and
				// restarts its sequence numbers (RFC 8446 §7.2).
				if len(postHandshake)+len(pt) > 1<<20 {
					return nil, fmt.Errorf("tlsreplay: TLS 1.3 %s post-handshake message exceeds 1 MiB", side)
				}
				postHandshake = append(postHandshake, pt...)
				for len(postHandshake) >= 4 {
					length := 4 + (int(postHandshake[1])<<16 | int(postHandshake[2])<<8 | int(postHandshake[3]))
					if length > len(postHandshake) {
						break
					}
					if postHandshake[0] == 24 { // KeyUpdate
						appSecret = hkdfExpandLabel(newHash, appSecret, "traffic upd", nil, hashLen)
						if app, err = newKeys13(appSecret, sp, newHash); err != nil {
							return nil, err
						}
					}
					postHandshake = postHandshake[length:]
				}
			}
			continue
		}
		if _, _, ok := handshake.open(rec); ok {
			pastEarly = true // encrypted handshake (EncryptedExtensions/Cert/Finished): skip
			continue
		}
		if !pastEarly {
			if pt, innerType, ok := early.open(rec); ok {
				switch {
				case innerType == 23 && len(pt) > 0:
					out = append(out, AppMessage{Role: role, Data: pt}.withCapturePoint(rec, completion))
					earlyMessages++
				case innerType == 22 && len(pt) > 0 && pt[0] == 5: // EndOfEarlyData
					earlyAccepted = true
				}
				continue
			}
			if earlyDataOffered && early == nil {
				return nil, fmt.Errorf("tlsreplay: the captured client sent TLS 1.3 early data (0-RTT); the key log needs its CLIENT_EARLY_TRAFFIC_SECRET line to decrypt it")
			}
		}
		if handshake == nil {
			return nil, fmt.Errorf("tlsreplay: TLS 1.3 %s record failed to decrypt under the application secret, and the keylog has no %s_HANDSHAKE_TRAFFIC_SECRET to try", side, side)
		}
		return nil, fmt.Errorf("tlsreplay: TLS 1.3 %s record failed to decrypt under both handshake and application secrets", side)
	}
	if earlyMessages > 0 && !earlyAccepted {
		// The client sends EndOfEarlyData only when the server accepted 0-RTT.
		// Rejected early data never reached the application, so it is not part
		// of the exchange to replay.
		out = out[earlyMessages:]
	}
	return out, nil
}

// tryOpen13 opens one TLS 1.3 record at seq, returning the inner plaintext, its
// content type, and whether auth succeeded.
func tryOpen13(aead cipher.AEAD, iv []byte, seq uint64, rec record) ([]byte, uint8, bool) {
	nonce := tls13Nonce(iv, seq)
	aad := []byte{rec.typ, byte(rec.ver >> 8), byte(rec.ver), byte(len(rec.body) >> 8), byte(len(rec.body))}
	inner, err := aead.Open(nil, nonce, rec.body, aad)
	if err != nil {
		return nil, 0, false
	}
	// Inner = content || content_type(1) || zero padding. Strip trailing zeros.
	i := len(inner) - 1
	for i >= 0 && inner[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, 0, true // all padding
	}
	return inner[:i], inner[i], true
}

func tls13KeyIV(secret []byte, sp suiteParams, newHash func() hash.Hash) (cipher.AEAD, []byte, error) {
	key := hkdfExpandLabel(newHash, secret, "key", nil, sp.keyLen)
	iv := hkdfExpandLabel(newHash, secret, "iv", nil, 12)
	if sp.chacha {
		aead, err := chacha20poly1305.New(key)
		return aead, iv, err
	}
	aead, err := newGCM(key)
	return aead, iv, err
}

// tls13Nonce XORs the seq number into the low 8 bytes of the write IV (RFC 8446 §5.3).
func tls13Nonce(iv []byte, seq uint64) []byte {
	nonce := append([]byte{}, iv...)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-8+i] ^= s[i]
	}
	return nonce
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
