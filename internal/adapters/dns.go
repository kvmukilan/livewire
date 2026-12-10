package adapters

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/kvmukilan/livewire/internal/replay"
)

type DNS struct {
	Transport replay.Transport
}

func (DNS) ResponseKey(m replay.Message) string { return fmt.Sprint(m.Fields["id"]) }

func (d DNS) Name() string {
	switch d.Transport {
	case replay.TransportTCP:
		return "dns/tcp"
	case replay.TransportUDP:
		return "dns/udp"
	default:
		return "dns"
	}
}
func (d DNS) Detect(s replay.Session) replay.Confidence {
	if d.Transport != "" && s.Transport != d.Transport {
		return 0
	}
	if c := portConfidence(s, 53); c > 0 {
		return c
	}
	p := firstPayload(s)
	if s.Transport == replay.TransportTCP {
		if msgs, err := (DNS{Transport: replay.TransportTCP}).Decode(replay.ClientToServer, p); err == nil && len(msgs) > 0 {
			return 40
		}
	}
	if s.Transport == replay.TransportUDP && len(p) >= 12 {
		if _, err := parseDNS(p); err == nil {
			return 25
		}
	}
	return 0
}

func (d DNS) Decode(_ replay.Direction, data []byte) ([]replay.Message, error) {
	if d.Transport != replay.TransportTCP {
		fields, err := parseDNS(data)
		if err != nil {
			return nil, err
		}
		return []replay.Message{{Kind: "dns", Raw: append([]byte(nil), data...), Fields: fields}}, nil
	}
	var out []replay.Message
	for len(data) > 0 {
		if len(data) < 2 {
			return nil, fmt.Errorf("dns/tcp: truncated length prefix")
		}
		n := int(binary.BigEndian.Uint16(data[:2]))
		if n < 12 || n > len(data)-2 {
			return nil, fmt.Errorf("dns/tcp: incomplete or invalid message length %d", n)
		}
		raw := data[2 : 2+n]
		data = data[2+n:]
		fields, err := parseDNS(raw)
		if err != nil {
			return nil, err
		}
		msgRaw := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
		msgRaw = append(msgRaw, raw...)
		fields["tcp"] = true
		out = append(out, replay.Message{Kind: "dns", Raw: msgRaw, Fields: fields})
	}
	return out, nil
}

func parseDNS(raw []byte) (map[string]any, error) {
	if len(raw) < 12 {
		return nil, fmt.Errorf("dns: message shorter than 12-byte header")
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	f := map[string]any{
		"id": binary.BigEndian.Uint16(raw[:2]), "qr": flags>>15 == 1,
		"rcode": uint8(flags & 0xf), "qdcount": binary.BigEndian.Uint16(raw[4:6]),
		"ancount": binary.BigEndian.Uint16(raw[6:8]),
	}
	if binary.BigEndian.Uint16(raw[4:6]) > 0 {
		name, off, err := dnsName(raw, 12, 0)
		if err != nil || off+4 > len(raw) {
			return nil, fmt.Errorf("dns: malformed question")
		}
		f["qname"], f["qtype"], f["qclass"] = name, binary.BigEndian.Uint16(raw[off:off+2]), binary.BigEndian.Uint16(raw[off+2:off+4])
	}
	normalized, err := normalizeDNS(raw)
	if err != nil {
		return nil, err
	}
	f["normalized"] = normalized
	return f, nil
}

func normalizeDNS(raw []byte) ([]byte, error) {
	if len(raw) < 12 {
		return nil, fmt.Errorf("dns: message shorter than 12-byte header")
	}
	out := append([]byte(nil), raw...)
	out[0], out[1] = 0, 0 // transaction ID is per-run state
	off := 12
	questions := int(binary.BigEndian.Uint16(raw[4:6]))
	for i := 0; i < questions; i++ {
		_, next, err := dnsName(raw, off, 0)
		if err != nil || next+4 > len(raw) {
			return nil, fmt.Errorf("dns: malformed question %d", i)
		}
		off = next + 4
	}
	records := int(binary.BigEndian.Uint16(raw[6:8])) + int(binary.BigEndian.Uint16(raw[8:10])) + int(binary.BigEndian.Uint16(raw[10:12]))
	for i := 0; i < records; i++ {
		_, next, err := dnsName(raw, off, 0)
		if err != nil || next+10 > len(raw) {
			return nil, fmt.Errorf("dns: malformed resource record %d", i)
		}
		// NAME is followed by TYPE, CLASS, TTL, RDLENGTH. TTL is expected to
		// drift between capture and replay and is the only RR field normalized.
		for j := next + 4; j < next+8; j++ {
			out[j] = 0
		}
		rdlen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
		off = next + 10 + rdlen
		if off > len(raw) {
			return nil, fmt.Errorf("dns: truncated resource record %d", i)
		}
		if binary.BigEndian.Uint16(raw[next:next+2]) == 41 {
			clearDNSServerCookie(out[next+10 : off])
		}
	}
	if off != len(raw) {
		return nil, fmt.Errorf("dns: %d trailing bytes", len(raw)-off)
	}
	return out, nil
}

// clearDNSServerCookie zeroes the server half of an EDNS COOKIE option (RFC
// 7873) in OPT record data. A server derives it from a timestamp or nonce and
// the client address, so like the transaction ID it is new on every exchange
// and says nothing about whether the device answered the same way. The client
// half, which the server echoes, is kept.
func clearDNSServerCookie(options []byte) {
	for len(options) >= 4 {
		code := binary.BigEndian.Uint16(options[:2])
		n := int(binary.BigEndian.Uint16(options[2:4]))
		if n > len(options)-4 {
			return
		}
		if code == 10 && n > 8 {
			for i := 4 + 8; i < 4+n; i++ {
				options[i] = 0
			}
		}
		options = options[4+n:]
	}
}

func dnsName(msg []byte, off, depth int) (string, int, error) {
	if depth > 16 || off >= len(msg) {
		return "", off, fmt.Errorf("invalid name")
	}
	var labels []string
	next := off
	for {
		if next >= len(msg) {
			return "", off, fmt.Errorf("truncated name")
		}
		n := int(msg[next])
		if n == 0 {
			return strings.Join(labels, "."), next + 1, nil
		}
		if n&0xc0 == 0xc0 {
			if next+1 >= len(msg) {
				return "", off, fmt.Errorf("truncated pointer")
			}
			ptr := (n&0x3f)<<8 | int(msg[next+1])
			tail, _, err := dnsName(msg, ptr, depth+1)
			if err != nil {
				return "", off, err
			}
			labels = append(labels, tail)
			return strings.Join(labels, "."), next + 2, nil
		}
		if n > 63 || next+1+n > len(msg) {
			return "", off, fmt.Errorf("invalid label")
		}
		labels = append(labels, string(msg[next+1:next+1+n]))
		next += n + 1
	}
}

func (DNS) Prepare(_ replay.Direction, msg replay.Message, state *replay.RuntimeState) ([]byte, error) {
	out := substitute(msg.Raw, state)
	if state == nil || state.Variables["dns.name"] == "" {
		return out, nil
	}
	tcp := false
	raw := out
	if v, _ := msg.Fields["tcp"].(bool); v {
		tcp, raw = true, out[2:]
	}
	_, qend, err := dnsName(raw, 12, 0)
	if err != nil || qend+4 > len(raw) {
		return nil, fmt.Errorf("dns: cannot substitute malformed question")
	}
	enc, err := encodeDNSName(state.Variables["dns.name"])
	if err != nil {
		return nil, err
	}
	rebuilt := append(append(append([]byte(nil), raw[:12]...), enc...), raw[qend:]...)
	if err := repointDNSNames(raw, rebuilt, qend, enc); err != nil {
		return nil, err
	}
	if tcp {
		out = binary.BigEndian.AppendUint16(nil, uint16(len(rebuilt)))
		out = append(out, rebuilt...)
		return out, nil
	}
	return rebuilt, nil
}

// repointDNSNames repairs compression pointers after the question name changed
// length. Records are compressed against the question and against each other,
// so every pointer past the question moves with the data it follows. A pointer
// to a parent domain inside the old question is kept only when the new name
// ends in that same domain; otherwise the record would silently name something
// else, and the substitution is refused.
func repointDNSNames(old, rebuilt []byte, qend int, name []byte) error {
	if binary.BigEndian.Uint16(old[4:6]) != 1 {
		return nil
	}
	delta := len(name) - (qend - 12)
	pointers, err := dnsPointerOffsets(old, qend+4)
	if err != nil {
		return err
	}
	for _, at := range pointers {
		target := int(binary.BigEndian.Uint16(old[at:at+2]) & 0x3fff)
		switch {
		case target >= qend:
			target += delta
		case target > 12:
			suffix := old[target:qend]
			if len(suffix) > len(name) || !bytes.EqualFold(name[len(name)-len(suffix):], suffix) || !dnsLabelBoundary(name, len(name)-len(suffix)) {
				parent, _, _ := dnsName(old, target, 0)
				return fmt.Errorf("dns: dns.name must stay under %q, which captured records are compressed against", parent)
			}
			target = 12 + len(name) - len(suffix)
		case target < 12:
			return fmt.Errorf("dns: compression pointer into the header")
		}
		if target > 0x3fff {
			return fmt.Errorf("dns: substituted name moves records beyond the compression range")
		}
		binary.BigEndian.PutUint16(rebuilt[at+delta:], 0xc000|uint16(target))
	}
	return nil
}

func dnsLabelBoundary(name []byte, at int) bool {
	for off := 0; off < len(name); off += int(name[off]) + 1 {
		if off == at {
			return true
		}
		if name[off] == 0 || name[off] > 63 {
			break
		}
	}
	return false
}

// dnsPointerOffsets returns where compression pointers sit in the record
// sections: in owner names and in the names of the record types RFC 1035 and
// RFC 3597 allow to be compressed.
func dnsPointerOffsets(msg []byte, off int) ([]int, error) {
	var out []int
	skipName := func(at int) (int, error) {
		for {
			if at >= len(msg) {
				return 0, fmt.Errorf("dns: truncated name")
			}
			n := int(msg[at])
			switch {
			case n == 0:
				return at + 1, nil
			case n&0xc0 == 0xc0:
				if at+2 > len(msg) {
					return 0, fmt.Errorf("dns: truncated pointer")
				}
				out = append(out, at)
				return at + 2, nil
			case n > 63:
				return 0, fmt.Errorf("dns: invalid label")
			}
			at += n + 1
		}
	}
	records := int(binary.BigEndian.Uint16(msg[6:8])) + int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	for i := 0; i < records; i++ {
		next, err := skipName(off)
		if err != nil || next+10 > len(msg) {
			return nil, fmt.Errorf("dns: malformed resource record %d", i)
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rdata := next + 10
		end := rdata + int(binary.BigEndian.Uint16(msg[next+8:next+10]))
		if end > len(msg) {
			return nil, fmt.Errorf("dns: truncated resource record %d", i)
		}
		names, skip := 0, 0
		switch rtype {
		case 2, 5, 12, 39: // NS, CNAME, PTR, DNAME
			names = 1
		case 6: // SOA: MNAME, RNAME
			names = 2
		case 15: // MX: preference, exchange
			names, skip = 1, 2
		case 33: // SRV: priority, weight, port, target
			names, skip = 1, 6
		}
		at := rdata + skip
		for n := 0; n < names && at < end; n++ {
			if at, err = skipName(at); err != nil || at > end {
				return nil, fmt.Errorf("dns: malformed resource record %d", i)
			}
		}
		off = end
	}
	return out, nil
}

func encodeDNSName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}, nil
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || len(out)+len(label)+2 > 255 {
			return nil, fmt.Errorf("dns: invalid name %q", name)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0), nil
}

func (d DNS) NormalizeExpected(direction replay.Direction, msg replay.Message, state *replay.RuntimeState) (replay.Message, error) {
	prepared, err := d.Prepare(direction, msg, state)
	if err != nil {
		return replay.Message{}, err
	}
	decoded, err := d.Decode(direction, prepared)
	if err != nil {
		return replay.Message{}, err
	}
	if len(decoded) != 1 {
		return replay.Message{}, fmt.Errorf("dns: expected exactly one normalized message, got %d", len(decoded))
	}
	return decoded[0], nil
}

func (DNS) Correlate(expected, actual replay.Message, _ *replay.RuntimeState) replay.Match {
	wid, wok := expected.Fields["id"].(uint16)
	gid, gok := actual.Fields["id"].(uint16)
	wq, gq := stringField(expected, "qname"), stringField(actual, "qname")
	wt, _ := expected.Fields["qtype"].(uint16)
	gt, _ := actual.Fields["qtype"].(uint16)
	wc, _ := expected.Fields["qclass"].(uint16)
	gc, _ := actual.Fields["qclass"].(uint16)
	key := fmt.Sprintf("id=%d question=%s/%d", wid, wq, wt)
	if !wok || !gok || wid != gid {
		return replay.Match{Key: key, Reason: fmt.Sprintf("transaction ID differs: got %d", gid)}
	}
	if !strings.EqualFold(wq, gq) || wt != gt || wc != gc || expected.Fields["qr"] != actual.Fields["qr"] {
		return replay.Match{Key: key, Reason: fmt.Sprintf("question differs: got %s/%d", gq, gt)}
	}
	return replay.Match{Matched: true, Key: key}
}

func (DNS) Compare(expected, actual replay.Message, mode replay.VerifyMode) []replay.Difference {
	var out []replay.Difference
	for _, key := range []string{"qname"} {
		if !strings.EqualFold(stringField(expected, key), stringField(actual, key)) {
			out = append(out, replay.Difference{Field: key, Expected: stringField(expected, key), Actual: stringField(actual, key), Structural: true})
		}
	}
	for _, key := range []string{"qtype", "rcode", "ancount"} {
		if fmt.Sprint(expected.Fields[key]) != fmt.Sprint(actual.Fields[key]) {
			out = append(out, replay.Difference{Field: key, Expected: fmt.Sprint(expected.Fields[key]), Actual: fmt.Sprint(actual.Fields[key]), Structural: true})
		}
	}
	if mode != replay.VerifyStrict {
		want, _ := expected.Fields["normalized"].([]byte)
		got, _ := actual.Fields["normalized"].([]byte)
		if !bytes.Equal(want, got) {
			out = append(out, replay.Difference{Field: "records", Expected: "same records ignoring transaction ID and TTL", Actual: "record data differs", Structural: true})
		}
	}
	if mode == replay.VerifyStrict && !bytes.Equal(expected.Raw, actual.Raw) {
		out = append(out, replay.Difference{Field: "message", Expected: "byte-identical including ID and TTL", Actual: "different bytes", Structural: true})
	}
	return out
}
