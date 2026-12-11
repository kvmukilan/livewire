package ipreasm

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/kvmukilan/livewire/internal/wire"
)

// tcpSegment builds a TCP header (with doff 5+len(options)/4) plus data. The
// checksum is left zero; callers fill it via a whole-datagram parse.
func tcpSegment(options, data []byte) []byte {
	hdr := 20 + len(options)
	s := make([]byte, hdr+len(data))
	binary.BigEndian.PutUint16(s[0:2], 40000)
	binary.BigEndian.PutUint16(s[2:4], 443)
	binary.BigEndian.PutUint32(s[4:8], 1000)
	binary.BigEndian.PutUint32(s[8:12], 2000)
	s[12] = byte(hdr/4) << 4
	s[13] = wire.FlagACK | wire.FlagPSH
	binary.BigEndian.PutUint16(s[14:16], 8192)
	copy(s[20:], options)
	copy(s[hdr:], data)
	return s
}

// checksummedTCP returns the segment with its checksum set, computed over the
// whole (unfragmented) datagram built by whole.
func checksummedTCP(t *testing.T, seg []byte, whole func([]byte) []byte) []byte {
	t.Helper()
	frame := whole(seg)
	p, err := wire.Parse(frame, wire.LinkEthernet)
	if err != nil {
		t.Fatalf("parse whole datagram: %v", err)
	}
	p.RecalcChecksums()
	return append([]byte(nil), frame[p.L3PayloadOffset():]...)
}

// A first fragment carrying only part of the TCP header (8 bytes, or the
// fixed header without all its options) must still be buffered and reassembled,
// not passed through raw with the rest of the set dropped.
func TestReassembleFirstFragmentWithSplitTCPHeader(t *testing.T) {
	options := []byte{2, 4, 0x05, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7} // doff 8
	data := bytes.Repeat([]byte("tiny-first-fragment!"), 3)
	for _, tc := range []struct {
		name    string
		ipv6    bool
		options []byte
		split   int
		pad     int // Ethernet padding byte for the first fragment, or -1
	}{
		{"IPv4 8 bytes", false, nil, 8, -1},
		{"IPv4 8 bytes zero-padded", false, nil, 8, 0},
		{"IPv4 8 bytes padded", false, nil, 8, 0x55},
		{"IPv4 16 bytes padded", false, nil, 16, 0x55},
		{"IPv4 options split", false, options, 24, -1},
		{"IPv6 8 bytes", true, nil, 8, -1},
		{"IPv6 options split", true, options, 24, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tcpSegment(tc.options, data)
			var seg []byte
			var frags [][]byte
			if tc.ipv6 {
				seg = checksummedTCP(t, raw, func(s []byte) []byte { return wholeIPv6(s) })
				f0 := makeIPv6Fragment(0x0badcafe, 0, true, seg[:tc.split])
				f1 := makeIPv6Fragment(0x0badcafe, tc.split, false, seg[tc.split:])
				for _, f := range [][]byte{f0, f1} {
					f[14+40] = wire.ProtoTCP // Fragment header next-header
				}
				frags = [][]byte{f0, f1}
			} else {
				seg = checksummedTCP(t, raw, func(s []byte) []byte { return makeIPv4(9, wire.ProtoTCP, 0, false, s) })
				frags = [][]byte{
					makeIPv4(9, wire.ProtoTCP, 0, true, seg[:tc.split]),
					makeIPv4(9, wire.ProtoTCP, tc.split, false, seg[tc.split:]),
				}
			}

			if tc.pad >= 0 {
				for len(frags[0]) < 60 {
					frags[0] = append(frags[0], byte(tc.pad))
				}
			}

			out, dropped, err := ReassembleAll(frags, wire.LinkEthernet)
			if err != nil {
				t.Fatal(err)
			}
			if dropped != 0 || len(out) != 1 {
				t.Fatalf("dropped=%d out=%d, want 0 and 1", dropped, len(out))
			}
			p, err := wire.Parse(out[0], wire.LinkEthernet)
			if err != nil {
				t.Fatalf("parse reassembled: %v", err)
			}
			if p.IsFragment() || !p.IsTCP() || p.SrcPort() != 40000 || p.DstPort() != 443 {
				t.Fatalf("fragment=%v tcp=%v ports=%d->%d", p.IsFragment(), p.IsTCP(), p.SrcPort(), p.DstPort())
			}
			if !bytes.Equal(p.Payload(), data) {
				t.Fatalf("payload=%q", p.Payload())
			}
			if ipOK, l4OK := p.VerifyChecksums(); !ipOK || !l4OK {
				t.Fatalf("checksums ip=%v tcp=%v", ipOK, l4OK)
			}
		})
	}
}

// wholeIPv6 wraps seg in an unfragmented Ethernet/IPv6/TCP frame with the same
// addresses makeIPv6Fragment uses.
func wholeIPv6(seg []byte) []byte {
	f := makeIPv6Fragment(0, 0, false, nil)
	l3 := 14
	frame := append([]byte(nil), f[:l3+40]...)
	frame[l3+6] = wire.ProtoTCP
	binary.BigEndian.PutUint16(frame[l3+4:l3+6], uint16(len(seg)))
	return append(frame, seg...)
}
