package edit

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/kvmukilan/livewire/internal/wire"
)

func buildTCP4(t *testing.T, src, dst string, sport, dport uint16, seq uint32, payload []byte) []byte {
	t.Helper()
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	tcp[13] = wire.FlagACK
	binary.BigEndian.PutUint16(tcp[14:16], 4096)
	copy(tcp[20:], payload)

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(tcp)))
	ip[8] = 64
	ip[9] = 6
	sa := netip.MustParseAddr(src).As4()
	da := netip.MustParseAddr(dst).As4()
	copy(ip[12:16], sa[:])
	copy(ip[16:20], da[:])

	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	return append(append(eth, ip...), tcp...)
}

func TestPNATPreservesHostBits(t *testing.T) {
	buf := buildTCP4(t, "10.5.6.7", "10.9.9.9", 1000, 2000, 42, []byte("hi"))
	r := &Rules{
		SrcIPMap: []IPMap{{
			Match:   netip.MustParsePrefix("10.0.0.0/8"),
			Rewrite: netip.MustParsePrefix("192.168.0.0/16"),
		}},
	}
	p, _ := wire.Parse(buf, wire.LinkEthernet)
	if !r.Apply(p) {
		t.Fatal("expected change")
	}
	q, _ := wire.Parse(buf, wire.LinkEthernet)
	// /16 rewrite: top 16 bits become 192.168, low 16 bits (6.7) preserved.
	if got := q.SrcIP(); got != netip.MustParseAddr("192.168.6.7") {
		t.Fatalf("pnat src = %v, want 192.168.6.7", got)
	}
	if ipOK, l4OK := q.VerifyChecksums(); !ipOK || !l4OK {
		t.Fatalf("checksums bad after pnat: ip=%v l4=%v", ipOK, l4OK)
	}
}

func TestPortMapAndSeqShift(t *testing.T) {
	buf := buildTCP4(t, "10.0.0.1", "10.0.0.2", 80, 12345, 1000, []byte("payload"))
	shift := uint32(0xFFFFFF00) // large shift to exercise wrapping
	r := &Rules{
		PortMap:  map[uint16]uint16{80: 8080},
		SeqShift: shift,
	}
	p, _ := wire.Parse(buf, wire.LinkEthernet)
	r.Apply(p)
	q, _ := wire.Parse(buf, wire.LinkEthernet)
	if q.SrcPort() != 8080 {
		t.Fatalf("port not remapped: %d", q.SrcPort())
	}
	if q.Seq().Uint32() != uint32(1000)+shift {
		t.Fatalf("seq shift wrong: %d", q.Seq().Uint32())
	}
	if _, l4OK := q.VerifyChecksums(); !l4OK {
		t.Fatal("tcp checksum bad after edit")
	}
}

func TestMACRewrite(t *testing.T) {
	buf := buildTCP4(t, "10.0.0.1", "10.0.0.2", 1, 2, 1, nil)
	smac := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	dmac := [6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	r := &Rules{SrcMAC: &smac, DstMAC: &dmac}
	p, _ := wire.Parse(buf, wire.LinkEthernet)
	r.Apply(p)
	q, _ := wire.Parse(buf, wire.LinkEthernet)
	if q.SrcMAC() != smac || q.DstMAC() != dmac {
		t.Fatalf("mac rewrite failed: %x %x", q.SrcMAC(), q.DstMAC())
	}
}

func TestVLANPushStrip(t *testing.T) {
	buf := buildTCP4(t, "10.0.0.1", "10.0.0.2", 1, 2, 1, []byte("x"))
	r := &Rules{PushVLAN: &VLANTag{VID: 100, PCP: 3}}
	tagged := r.PreTransform(buf)
	if len(tagged) != len(buf)+4 {
		t.Fatalf("push vlan len = %d, want %d", len(tagged), len(buf)+4)
	}
	p, err := wire.Parse(tagged, wire.LinkEthernet)
	if err != nil || !p.IsTCP() {
		t.Fatalf("tagged parse: %v", err)
	}
	// Strip returns to original length and remains parseable.
	strip := &Rules{StripVLAN: true}
	back := strip.PreTransform(tagged)
	if len(back) != len(buf) {
		t.Fatalf("strip vlan len = %d, want %d", len(back), len(buf))
	}
}

// A runt frame cut off inside its VLAN tag must pass through strip-VLAN
// unchanged rather than crash the whole rewrite run.
func TestStripVLANTruncatedTagFrame(t *testing.T) {
	strip := &Rules{StripVLAN: true}
	for n := 14; n < 18; n++ {
		runt := make([]byte, n)
		binary.BigEndian.PutUint16(runt[12:14], 0x8100)
		if got := strip.PreTransform(runt); len(got) != n {
			t.Fatalf("len %d: strip vlan len = %d, want unchanged", n, len(got))
		}
	}
}

// fragmentUDP4 builds a UDP datagram with a valid checksum and splits it into
// two IPv4 fragments, as a capture of a datagram larger than the MTU holds it.
func fragmentUDP4(t *testing.T, src, dst string, sport, dport uint16, data []byte) [][]byte {
	t.Helper()
	udp := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], data)
	frame := func(offset int, more bool, payload []byte) []byte {
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(payload)))
		binary.BigEndian.PutUint16(ip[4:6], 0x4242)
		word := uint16(offset / 8)
		if more {
			word |= 0x2000
		}
		binary.BigEndian.PutUint16(ip[6:8], word)
		ip[8], ip[9] = 64, 17
		sa, da := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
		copy(ip[12:16], sa[:])
		copy(ip[16:20], da[:])
		eth := make([]byte, 14)
		binary.BigEndian.PutUint16(eth[12:14], 0x0800)
		return append(append(eth, ip...), payload...)
	}
	whole := frame(0, false, udp)
	p, err := wire.Parse(whole, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	p.RecalcChecksums()
	udp = whole[34:]
	return [][]byte{frame(0, true, udp[:24]), frame(24, false, udp[24:])}
}

// joinFragments4 concatenates two IPv4 fragments without touching the
// transport checksum, the way the receiving host reassembles them.
func joinFragments4(t *testing.T, fragments [][]byte) *wire.Packet {
	t.Helper()
	whole := append(append([]byte(nil), fragments[0]...), fragments[1][34:]...)
	binary.BigEndian.PutUint16(whole[16:18], uint16(len(whole)-14))
	whole[20], whole[21] = 0, 0
	p, err := wire.Parse(whole, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRewriteKeepsFragmentedDatagramChecksumValid(t *testing.T) {
	fragments := fragmentUDP4(t, "10.5.6.7", "10.9.9.9", 5060, 5061, []byte("a datagram larger than the path MTU, split in two"))
	if _, l4OK := joinFragments4(t, fragments).VerifyChecksums(); !l4OK {
		t.Fatal("test datagram is not valid before the rewrite")
	}
	ttl := uint8(17)
	r := &Rules{
		SrcIPMap: []IPMap{{Match: netip.MustParsePrefix("10.5.0.0/16"), Rewrite: netip.MustParsePrefix("192.168.0.0/16")}},
		DstIPMap: []IPMap{{Match: netip.MustParsePrefix("10.9.0.0/16"), Rewrite: netip.MustParsePrefix("172.16.0.0/16")}},
		PortMap:  map[uint16]uint16{5061: 15061},
		TTL:      &ttl,
	}
	for i, fragment := range fragments {
		p, err := wire.Parse(fragment, wire.LinkEthernet)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Apply(p) {
			t.Fatalf("fragment %d not rewritten", i)
		}
		if ipOK, _ := p.VerifyChecksums(); !ipOK {
			t.Fatalf("fragment %d IPv4 header checksum invalid", i)
		}
	}
	p := joinFragments4(t, fragments)
	if p.SrcIP() != netip.MustParseAddr("192.168.6.7") || p.DstIP() != netip.MustParseAddr("172.16.9.9") || p.DstPort() != 15061 {
		t.Fatalf("rewritten tuple %s -> %s:%d", p.SrcIP(), p.DstIP(), p.DstPort())
	}
	if _, l4OK := p.VerifyChecksums(); !l4OK {
		t.Fatal("rewrite corrupted the UDP checksum of a fragmented datagram")
	}
}

func TestSeqShiftMovesSACKEdgesAndLeavesUnusedAckField(t *testing.T) {
	shift := uint32(0xFFFFFF00)
	withOptions := func(flags uint8, ack uint32, options []byte) []byte {
		buf := buildTCP4(t, "10.0.0.1", "10.0.0.2", 80, 12345, 1000, nil)
		tcp := append(append([]byte(nil), buf[34:54]...), options...)
		tcp[12] = byte((len(tcp) / 4) << 4)
		tcp[13] = flags
		binary.BigEndian.PutUint32(tcp[8:12], ack)
		out := append(append([]byte(nil), buf[:34]...), tcp...)
		binary.BigEndian.PutUint16(out[16:18], uint16(len(out)-14))
		return out
	}
	sack := []byte{1, 1, 5, 10, 0, 0, 0x13, 0x88, 0, 0, 0x17, 0x70} // NOP NOP SACK 5000-6000
	buf := withOptions(wire.FlagACK, 4000, sack)
	p, err := wire.Parse(buf, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	(&Rules{SeqShift: shift}).Apply(p)
	q, _ := wire.Parse(buf, wire.LinkEthernet)
	blocks := q.SACKBlocks()
	if q.AckNum().Uint32() != uint32(4000)+shift || len(blocks) != 1 || blocks[0] != [2]uint32{uint32(5000) + shift, uint32(6000) + shift} {
		t.Fatalf("ack=%d sack=%v: SACK edges must move with the acknowledgement", q.AckNum().Uint32(), blocks)
	}
	if _, l4OK := q.VerifyChecksums(); !l4OK {
		t.Fatal("tcp checksum bad after shift")
	}

	syn := withOptions(wire.FlagSYN, 0, nil)
	p, err = wire.Parse(syn, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	(&Rules{SeqShift: shift}).Apply(p)
	q, _ = wire.Parse(syn, wire.LinkEthernet)
	if q.Seq().Uint32() != uint32(1000)+shift || q.AckNum().Uint32() != 0 {
		t.Fatalf("SYN seq=%d ack=%d; the acknowledgement field of a SYN is unused and must stay zero", q.Seq().Uint32(), q.AckNum().Uint32())
	}
}
