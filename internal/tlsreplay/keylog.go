// Package tlsreplay re-terminates captured TLS sessions: rather than replaying
// ciphertext (which no fresh handshake would accept), it opens a new TLS
// connection to the device and replays the decrypted application-layer messages.
//
// This file parses an SSLKEYLOGFILE; without the session keys the captured
// application data can't be decrypted.
package tlsreplay

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf16"
)

// KeyLog holds NSS-format key material indexed by client random. TLS 1.2 uses
// CLIENT_RANDOM (the master secret); TLS 1.3 uses the *_TRAFFIC_SECRET labels.
type KeyLog struct {
	// entries maps client_random (lowercase hex) -> label -> secret bytes.
	entries map[string]map[string][]byte
}

// ParseKeyLog reads NSS SSLKEYLOGFILE lines, skipping comments and malformed lines.
func ParseKeyLog(r io.Reader) (*KeyLog, error) {
	kl := &KeyLog{entries: map[string]map[string][]byte{}}
	r, err := keyLogText(r)
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		label, cr, secretHex := f[0], strings.ToLower(f[1]), f[2]
		secret, err := hex.DecodeString(secretHex)
		if err != nil {
			continue
		}
		if _, err := hex.DecodeString(cr); err != nil {
			continue
		}
		m := kl.entries[cr]
		if m == nil {
			m = map[string][]byte{}
			kl.entries[cr] = m
		}
		m[label] = secret
	}
	return kl, sc.Err()
}

// keyLogText removes the byte-order mark some editors and shells put in front
// of a key log, and converts UTF-16 (what Windows PowerShell redirection
// writes) to the ASCII the NSS format uses. Without this the first line of a
// UTF-8 file with a BOM carried an unknown label, and a UTF-16 file parsed as
// empty, so matching secrets were reported as missing.
func keyLogText(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	head, _ := br.Peek(3)
	switch {
	case bytes.HasPrefix(head, []byte{0xEF, 0xBB, 0xBF}):
		_, _ = br.Discard(3)
		return br, nil
	case bytes.HasPrefix(head, []byte{0xFF, 0xFE}), bytes.HasPrefix(head, []byte{0xFE, 0xFF}):
		raw, err := io.ReadAll(br)
		if err != nil {
			return nil, err
		}
		var order binary.ByteOrder = binary.LittleEndian
		if raw[0] == 0xFE {
			order = binary.BigEndian
		}
		raw = raw[2:]
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = order.Uint16(raw[2*i:])
		}
		return strings.NewReader(string(utf16.Decode(units))), nil
	}
	return br, nil
}

// ParseKeyLogStrict validates embedded capture secrets without silently
// discarding malformed lines or accepting conflicting values for one key.
// Diagnostics deliberately contain no key material or client random.
func ParseKeyLogStrict(data []byte) (*KeyLog, error) {
	text, err := keyLogText(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("embedded TLS secrets are not readable text")
	}
	if data, err = io.ReadAll(text); err != nil {
		return nil, fmt.Errorf("embedded TLS secrets are not readable text")
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), 1<<20)
	seen := map[string][]byte{}
	lines := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("embedded TLS secrets contain a malformed NSS entry")
		}
		random, err := hex.DecodeString(f[1])
		if err != nil || len(random) != 32 {
			return nil, fmt.Errorf("embedded TLS secrets contain an invalid client random")
		}
		secret, err := hex.DecodeString(f[2])
		if err != nil {
			return nil, fmt.Errorf("embedded TLS secrets contain invalid secret encoding")
		}
		valid := false
		switch f[0] {
		case "CLIENT_RANDOM":
			valid = len(secret) == 48
		case "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "CLIENT_EARLY_TRAFFIC_SECRET", "EARLY_EXPORTER_SECRET", "EXPORTER_SECRET":
			valid = len(secret) == 32 || len(secret) == 48
		}
		if !valid {
			return nil, fmt.Errorf("embedded TLS secrets contain an unsupported label or invalid secret length")
		}
		id := f[0] + "/" + strings.ToLower(f[1])
		if previous, ok := seen[id]; ok && !bytes.Equal(previous, secret) {
			return nil, fmt.Errorf("embedded TLS secrets contain conflicting entries")
		}
		seen[id] = secret
		lines++
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("embedded TLS secrets exceed the NSS line limit")
	}
	if lines == 0 {
		return nil, fmt.Errorf("embedded TLS secrets contain no usable NSS entries")
	}
	return ParseKeyLog(bytes.NewReader(data))
}

// Secret returns the secret for a client random and label, if present.
func (kl *KeyLog) Secret(clientRandomHex, label string) ([]byte, bool) {
	m := kl.entries[strings.ToLower(clientRandomHex)]
	if m == nil {
		return nil, false
	}
	s, ok := m[label]
	return s, ok
}

// Has reports whether any key material exists for a client random.
func (kl *KeyLog) Has(clientRandomHex string) bool {
	_, ok := kl.entries[strings.ToLower(clientRandomHex)]
	return ok
}

// Count reports how many distinct sessions the log carries keys for.
func (kl *KeyLog) Count() int { return len(kl.entries) }

// FilterClientRandoms exports only entries whose client-random SHA256 occurs
// in the supplied capture. Hashes use ClientHelloMetadata.RandomSHA256 format.
// The result contains secrets; callers must not log it or include it in reports.
func (kl *KeyLog) FilterClientRandoms(hashes map[string]bool) ([]byte, int) {
	var lines []string
	count := 0
	for random, labels := range kl.entries {
		raw, err := hex.DecodeString(random)
		if err != nil || len(raw) != 32 || !hashes[fmt.Sprintf("sha256:%x", sha256.Sum256(raw))] {
			continue
		}
		included := false
		for label, secret := range labels {
			switch label {
			case "CLIENT_RANDOM", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0":
			case "CLIENT_EARLY_TRAFFIC_SECRET":
				// Protects the requests a resuming client sent as 0-RTT data.
			default:
				continue // Exporter secrets are not needed for replay.
			}
			lines = append(lines, fmt.Sprintf("%s %s %x\n", label, random, secret))
			included = true
		}
		if included {
			count++
		}
	}
	sort.Strings(lines)
	return []byte(strings.Join(lines, "")), count
}

func (kl *KeyLog) String() string {
	return fmt.Sprintf("TLS key log (%d sessions; secrets redacted)", kl.Count())
}
func (kl *KeyLog) GoString() string { return kl.String() }
