package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

// firstFragment cuts a whole frame down to its first n transport bytes and
// marks it as the offset-0 fragment of a larger datagram (IPv4 MF, or an IPv6
// Fragment header with the M bit).
func firstFragment(t *testing.T, whole []byte, n int) []byte {
	t.Helper()
	p := mustParse(t, whole)
	l3, l4 := p.L3Offset(), p.L3PayloadOffset()
	data := whole[l4 : l4+n]
	if p.IsIPv4() {
		frame := append(append([]byte(nil), whole[:l4]...), data...)
		binary.BigEndian.PutUint16(frame[l3+2:l3+4], uint16(len(frame)-l3))
		binary.BigEndian.PutUint16(frame[l3+6:l3+8], 0x2000)
		return frame
	}
	frame := append([]byte(nil), whole[:l4]...)
	fh := make([]byte, 8)
	fh[0] = frame[l3+6]
	binary.BigEndian.PutUint16(fh[2:4], 1) // offset 0, M=1
	binary.BigEndian.PutUint32(fh[4:8], 99)
	frame[l3+6] = ext6Fragment
	frame = append(append(frame, fh...), data...)
	binary.BigEndian.PutUint16(frame[l3+4:l3+6], uint16(8+len(data)))
	return frame
}

// padTo60 appends Ethernet minimum-frame padding of byte fill.
func padTo60(frame []byte, fill byte) []byte {
	for len(frame) < 60 {
		frame = append(frame, fill)
	}
	return frame
}

// A first fragment whose transport header continues in the next fragment is a
// valid IP fragment, not a short frame: it must parse so it can be reassembled.
func TestFirstFragmentWithSplitTransportHeaderParses(t *testing.T) {
	v4src, v4dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	v6src, v6dst := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	opts := []byte{2, 4, 0x05, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7} // MSS, NOP, NOP, SACK-perm, NOP, WS: 12 bytes, doff 8
	payload := bytes.Repeat([]byte("p"), 32)
	for _, tc := range []struct {
		name  string
		whole []byte
		n     int
		pad   int // Ethernet padding byte, or -1 for none
	}{
		{"IPv4 TCP 8 bytes", buildTCP(t, tcpSpec{src: v4src, dst: v4dst, sport: 1, dport: 2, payload: payload}), 8, -1},
		{"IPv4 TCP 8 bytes zero-padded", buildTCP(t, tcpSpec{src: v4src, dst: v4dst, sport: 1, dport: 2, payload: payload}), 8, 0},
		{"IPv4 TCP 8 bytes padded", buildTCP(t, tcpSpec{src: v4src, dst: v4dst, sport: 1, dport: 2, payload: payload}), 8, 0x55},
		{"IPv4 TCP 16 bytes padded", buildTCP(t, tcpSpec{src: v4src, dst: v4dst, sport: 1, dport: 2, payload: payload}), 16, 0x55},
		{"IPv4 TCP options split", buildTCP(t, tcpSpec{src: v4src, dst: v4dst, sport: 1, dport: 2, options: opts, payload: payload}), 24, -1},
		{"IPv4 UDP 4 bytes", buildUDP(t, v4src, v4dst, payload), 4, -1},
		{"IPv4 UDP 4 bytes padded", buildUDP(t, v4src, v4dst, payload), 4, 0x55},
		{"IPv6 TCP 8 bytes", buildTCP(t, tcpSpec{src: v6src, dst: v6dst, sport: 1, dport: 2, payload: payload}), 8, -1},
		{"IPv6 TCP options split", buildTCP(t, tcpSpec{src: v6src, dst: v6dst, sport: 1, dport: 2, options: opts, payload: payload}), 24, -1},
		{"IPv6 UDP 4 bytes", buildUDP(t, v6src, v6dst, payload), 4, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := firstFragment(t, tc.whole, tc.n)
			l4 := len(frame) - tc.n
			if tc.pad >= 0 {
				frame = padTo60(frame, byte(tc.pad))
			}
			p, err := Parse(frame, LinkEthernet)
			if err != nil {
				t.Fatalf("parse first fragment: %v", err)
			}
			if !p.IsFragment() || !p.MoreFragments() || p.FragmentOffset() != 0 {
				t.Fatalf("fragment=%v more=%v offset=%d", p.IsFragment(), p.MoreFragments(), p.FragmentOffset())
			}
			if p.IsTCP() || p.IsUDP() || p.SrcPort() != 0 || p.PayloadLen() != 0 {
				t.Fatalf("transport parsed from a partial header: tcp=%v udp=%v sport=%d payload=%d", p.IsTCP(), p.IsUDP(), p.SrcPort(), p.PayloadLen())
			}
			if p.L3PayloadOffset() != l4 {
				t.Fatalf("L3 payload offset=%d, want %d", p.L3PayloadOffset(), l4)
			}
			// Edits on such a fragment must not touch the transport bytes.
			before := append([]byte(nil), frame[p.L3PayloadOffset():]...)
			edit, ok := p.BeginFragmentEdit()
			if !ok {
				t.Fatal("BeginFragmentEdit refused a fragment")
			}
			p.SetSrcPort(9)
			p.SetTTL(3)
			edit.Finish()
			p.RecalcChecksums()
			if !bytes.Equal(frame[p.L3PayloadOffset():], before) {
				t.Fatal("transport bytes changed on a fragment with an unparsed header")
			}
		})
	}
}

// The tolerance is only for fragments: a whole datagram that cannot hold its
// transport header is still short.
func TestWholeDatagramWithShortTransportHeaderIsShort(t *testing.T) {
	whole := buildTCP(t, tcpSpec{src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("192.0.2.2")})
	l3 := 14
	frame := append([]byte(nil), whole[:l3+20+8]...)
	binary.BigEndian.PutUint16(frame[l3+2:l3+4], 28)
	if _, err := Parse(frame, LinkEthernet); !errors.Is(err, ErrShort) {
		t.Fatalf("whole datagram with 8 TCP bytes: err=%v, want ErrShort", err)
	}
	// Same with the DF bit (not a fragment) and a data offset past the frame.
	whole = buildTCP(t, tcpSpec{src: netip.MustParseAddr("192.0.2.1"), dst: netip.MustParseAddr("192.0.2.2"), options: make([]byte, 12)})
	frame = append([]byte(nil), whole[:l3+20+24]...)
	binary.BigEndian.PutUint16(frame[l3+2:l3+4], 44)
	if _, err := Parse(frame, LinkEthernet); !errors.Is(err, ErrShort) {
		t.Fatalf("whole datagram with split TCP options: err=%v, want ErrShort", err)
	}
}
