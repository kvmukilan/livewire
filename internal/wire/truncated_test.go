package wire

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// buildUDP builds an Ethernet/IP/UDP frame with a valid UDP checksum.
func buildUDP(t *testing.T, src, dst netip.Addr, payload []byte) []byte {
	t.Helper()
	frame := buildTCP(t, tcpSpec{src: src, dst: dst})
	l3 := 14
	var hdrLen int
	if src.Is4() {
		hdrLen = 20
		frame[l3+9] = ProtoUDP
		binary.BigEndian.PutUint16(frame[l3+2:l3+4], uint16(20+8+len(payload)))
	} else {
		hdrLen = 40
		frame[l3+6] = ProtoUDP
		binary.BigEndian.PutUint16(frame[l3+4:l3+6], uint16(8+len(payload)))
	}
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], 5000)
	binary.BigEndian.PutUint16(udp[2:4], 5001)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	frame = append(frame[:l3+hdrLen], udp...)
	mustParse(t, frame).RecalcChecksums()
	return frame
}

type truncCase struct {
	name    string
	build   func(t *testing.T) []byte
	csumOff int // transport checksum offset within the L4 header
}

func truncCases() []truncCase {
	payload := bytes.Repeat([]byte("snaplen!"), 13)[:100]
	v4s, v4d := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.2")
	v6s, v6d := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	tcp := func(src, dst netip.Addr) func(t *testing.T) []byte {
		return func(t *testing.T) []byte {
			frame := buildTCP(t, tcpSpec{src: src, dst: dst, sport: 1200, dport: 80, seq: 7, flags: FlagACK | FlagPSH, window: 4096, payload: payload})
			mustParse(t, frame).RecalcChecksums()
			return frame
		}
	}
	udp := func(src, dst netip.Addr) func(t *testing.T) []byte {
		return func(t *testing.T) []byte { return buildUDP(t, src, dst, payload) }
	}
	return []truncCase{
		{"IPv4/TCP", tcp(v4s, v4d), 16},
		{"IPv4/UDP", udp(v4s, v4d), 6},
		{"IPv6/TCP", tcp(v6s, v6d), 16},
		{"IPv6/UDP", udp(v6s, v6d), 6},
	}
}

// A snaplen-truncated frame lacks transport bytes its checksum covers, so the
// checksum can be neither verified nor recomputed from the captured bytes.
func TestTruncatedTransportChecksumIsUnverifiableAndKept(t *testing.T) {
	for _, tc := range truncCases() {
		t.Run(tc.name, func(t *testing.T) {
			full := tc.build(t)
			if ipOK, l4OK := mustParse(t, full).VerifyChecksums(); !ipOK || !l4OK {
				t.Fatalf("untruncated frame invalid: ip=%v l4=%v", ipOK, l4OK)
			}
			frame := append([]byte(nil), full[:len(full)-4]...) // snaplen cut
			p := mustParse(t, frame)
			off := p.l4Off + tc.csumOff
			want := binary.BigEndian.Uint16(frame[off : off+2])
			if ipOK, l4OK := p.VerifyChecksums(); !ipOK || !l4OK {
				t.Fatalf("truncated frame reported ip=%v l4=%v, want both true", ipOK, l4OK)
			}
			if p.IsIPv4() {
				frame[14+8] = 9 // change the TTL so the IPv4 header checksum must be redone
			}
			p.RecalcChecksums()
			if got := binary.BigEndian.Uint16(frame[off : off+2]); got != want {
				t.Fatalf("RecalcChecksums replaced transport checksum %04x with %04x", want, got)
			}
			if ipOK, _ := p.VerifyChecksums(); !ipOK {
				t.Fatal("IPv4 header checksum not recalculated")
			}
		})
	}
}

// Segmentation-offload frames (IP length 0) and complete frames are still
// verified and recalculated.
func TestUntruncatedTransportChecksumStillVerified(t *testing.T) {
	for _, tc := range truncCases() {
		for _, tso := range []bool{false, true} {
			name := tc.name
			if tso {
				name += "/TSO"
			}
			t.Run(name, func(t *testing.T) {
				frame := tc.build(t)
				p := mustParse(t, frame)
				if tso {
					if p.IsIPv4() {
						binary.BigEndian.PutUint16(frame[14+2:14+4], 0)
					} else {
						binary.BigEndian.PutUint16(frame[14+4:14+6], 0)
					}
					p = mustParse(t, frame)
				}
				off := p.l4Off + tc.csumOff
				frame[off] ^= 0xff
				if _, l4OK := p.VerifyChecksums(); l4OK {
					t.Fatal("corrupted transport checksum reported correct")
				}
				p.RecalcChecksums()
				if ipOK, l4OK := p.VerifyChecksums(); !ipOK || !l4OK {
					t.Fatalf("after RecalcChecksums: ip=%v l4=%v", ipOK, l4OK)
				}
			})
		}
	}
}
