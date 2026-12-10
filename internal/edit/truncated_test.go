package edit

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/kvmukilan/livewire/internal/wire"
)

// buildUDP4 builds an Ethernet/IPv4/UDP frame with valid checksums.
func buildUDP4(t *testing.T, src, dst string, sport, dport uint16, data []byte) []byte {
	t.Helper()
	udp := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], data)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(udp)))
	ip[8], ip[9] = 64, 17
	sa, da := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(ip[12:16], sa[:])
	copy(ip[16:20], da[:])
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	frame := append(append(eth, ip...), udp...)
	p, err := wire.Parse(frame, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	p.RecalcChecksums()
	return frame
}

// A snaplen-truncated datagram keeps the checksum it was captured with when
// only fields outside the transport checksum change, and carries tuple edits
// into it exactly as they would apply to the whole datagram.
func TestRewriteKeepsTruncatedDatagramChecksum(t *testing.T) {
	full := buildUDP4(t, "10.5.6.7", "10.9.9.9", 5060, 5061, bytes.Repeat([]byte{0xa5, 0x3c, 0x71}, 34)[:100])
	truncated := func() []byte { return append([]byte(nil), full[:len(full)-4]...) }
	stored := func(frame []byte) uint16 { return binary.BigEndian.Uint16(frame[40:42]) }
	apply := func(r *Rules, frame []byte) *wire.Packet {
		p, err := wire.Parse(frame, wire.LinkEthernet)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Apply(p) {
			t.Fatal("frame not rewritten")
		}
		return p
	}

	ttl := uint8(17)
	frame := truncated()
	p := apply(&Rules{TTL: &ttl}, frame)
	if got := stored(frame); got != stored(full) {
		t.Fatalf("TTL rewrite changed the UDP checksum from %04x to %04x", stored(full), got)
	}
	if ipOK, l4OK := p.VerifyChecksums(); !ipOK || !l4OK {
		t.Fatalf("after TTL rewrite: ip=%v l4=%v", ipOK, l4OK)
	}

	tuple := &Rules{
		SrcIPMap: []IPMap{{Match: netip.MustParsePrefix("10.5.0.0/16"), Rewrite: netip.MustParsePrefix("192.168.0.0/16")}},
		PortMap:  map[uint16]uint16{5061: 15061},
		TTL:      &ttl,
	}
	frame = truncated()
	p = apply(tuple, frame)
	whole := append([]byte(nil), full...)
	apply(tuple, whole)
	if got, want := stored(frame), stored(whole); got != want {
		t.Fatalf("tuple rewrite stored UDP checksum %04x, the whole datagram needs %04x", got, want)
	}
	if ipOK, _ := p.VerifyChecksums(); !ipOK {
		t.Fatal("IPv4 header checksum invalid after tuple rewrite")
	}
}
