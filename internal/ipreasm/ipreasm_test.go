package ipreasm

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/wire"
)

// makeIPv4 builds an Ethernet/IPv4 frame. mf sets More-Fragments; fragOff is the
// byte offset (a multiple of 8).
func makeIPv4(id uint16, proto uint8, fragOff int, mf bool, payload []byte) []byte {
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(ip[4:6], id)
	word := uint16(fragOff/8) & 0x1fff
	if mf {
		word |= 0x2000
	}
	binary.BigEndian.PutUint16(ip[6:8], word)
	ip[8] = 64
	ip[9] = proto
	sa := netip.MustParseAddr("10.0.0.1").As4()
	da := netip.MustParseAddr("10.0.0.2").As4()
	copy(ip[12:16], sa[:])
	copy(ip[16:20], da[:])
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	return append(append(eth, ip...), payload...)
}

// udpDatagram builds a UDP header + data.
func udpDatagram(sport, dport uint16, data []byte) []byte {
	u := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(data)))
	copy(u[8:], data)
	return u
}

func TestReassembleTwoFragments(t *testing.T) {
	// 24-byte UDP datagram (8 header + 16 data) split in two: frag0 = UDP header +
	// first 8 data (offset 0, MF=1), frag1 = last 8 data (offset 16, MF=0).
	full := udpDatagram(1000, 2000, []byte("0123456789ABCDEF")) // 8 + 16 = 24 bytes
	frag0 := makeIPv4(42, 17, 0, true, full[:16])               // UDP hdr(8) + 8 data
	frag1 := makeIPv4(42, 17, 16, false, full[16:])             // remaining 8 data

	out, dropped, err := ReassembleAll([][]byte{frag0, frag1}, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if dropped != 0 {
		t.Fatalf("expected 0 dropped, got %d", dropped)
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 reassembled frame, got %d", len(out))
	}

	p, err := wire.Parse(out[0], wire.LinkEthernet)
	if err != nil {
		t.Fatalf("parse reassembled: %v", err)
	}
	if p.IsFragment() {
		t.Fatal("reassembled frame should not be a fragment")
	}
	if !p.IsUDP() {
		t.Fatal("reassembled transport should be UDP")
	}
	if p.PayloadLen() != 16 {
		t.Fatalf("reassembled UDP payload = %d, want 16", p.PayloadLen())
	}
	if got := p.Payload()[:16]; !bytes.Equal(got, []byte("0123456789ABCDEF")) {
		t.Fatalf("reassembled payload mismatch: %q", got)
	}
	if ipOK, l4OK := p.VerifyChecksums(); !ipOK || !l4OK {
		t.Fatalf("reassembled checksums invalid (ip=%v l4=%v)", ipOK, l4OK)
	}
}

func TestReassembleThreeFragmentsOutOfOrder(t *testing.T) {
	full := udpDatagram(1, 2, bytes.Repeat([]byte("X"), 40)) // 8 + 40 = 48 bytes
	f0 := makeIPv4(7, 17, 0, true, full[:24])                // offset 0
	f1 := makeIPv4(7, 17, 24, true, full[24:40])             // offset 24
	f2 := makeIPv4(7, 17, 40, false, full[40:])              // offset 40, last
	// Deliver out of order.
	out, dropped, err := ReassembleAll([][]byte{f2, f0, f1}, wire.LinkEthernet)
	if err != nil || dropped != 0 || len(out) != 1 {
		t.Fatalf("out-of-order reassembly failed: err=%v dropped=%d n=%d", err, dropped, len(out))
	}
	p, _ := wire.Parse(out[0], wire.LinkEthernet)
	if p.PayloadLen() != 40 {
		t.Fatalf("payload = %d, want 40", p.PayloadLen())
	}
}

func TestIncompleteFragmentsDropped(t *testing.T) {
	full := udpDatagram(1, 2, bytes.Repeat([]byte("Y"), 24))
	f0 := makeIPv4(9, 17, 0, true, full[:16]) // first only; last never arrives
	out, dropped, err := ReassembleAll([][]byte{f0}, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 || dropped != 1 {
		t.Fatalf("incomplete set should drop: out=%d dropped=%d", len(out), dropped)
	}
}

func TestNonFragmentsPassThrough(t *testing.T) {
	whole := makeIPv4(1, 17, 0, false, udpDatagram(1, 2, []byte("hi")))
	out, _, err := ReassembleAll([][]byte{whole}, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || !bytes.Equal(out[0], whole) {
		t.Fatal("non-fragment should pass through unchanged")
	}
}

func TestFragmentAccessors(t *testing.T) {
	f := makeIPv4(0x1234, 6, 1480, true, []byte("data"))
	p, err := wire.Parse(f, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if p.FragmentID() != 0x1234 {
		t.Fatalf("id = %#x", p.FragmentID())
	}
	if p.FragmentOffset() != 1480 {
		t.Fatalf("offset = %d, want 1480", p.FragmentOffset())
	}
	if !p.MoreFragments() || !p.IsFragment() {
		t.Fatal("MF/IsFragment should be true")
	}
}

func makeIPv6Fragment(id uint32, offset int, more bool, payload []byte) []byte {
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(8+len(payload)))
	ip[6], ip[7] = 44, 64
	src := netip.MustParseAddr("2001:db8::1").As16()
	dst := netip.MustParseAddr("2001:db8::2").As16()
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	fh := make([]byte, 8)
	fh[0] = wire.ProtoUDP
	word := uint16(offset/8) << 3
	if more {
		word |= 1
	}
	binary.BigEndian.PutUint16(fh[2:4], word)
	binary.BigEndian.PutUint32(fh[4:8], id)
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x86dd)
	return append(append(append(eth, ip...), fh...), payload...)
}

func TestReassembleIPv6Fragments(t *testing.T) {
	full := udpDatagram(1200, 5300, []byte("0123456789ABCDEF"))
	f0 := makeIPv6Fragment(0x10203040, 0, true, full[:16])
	f1 := makeIPv6Fragment(0x10203040, 16, false, full[16:])

	p0, err := wire.Parse(f0, wire.LinkEthernet)
	if err != nil || !p0.IsFragment() || p0.FragmentOffset() != 0 || !p0.MoreFragments() {
		t.Fatalf("IPv6 fragment accessors: err=%v fragment=%v offset=%d more=%v", err, p0.IsFragment(), p0.FragmentOffset(), p0.MoreFragments())
	}
	out, dropped, err := ReassembleAll([][]byte{f1, f0}, wire.LinkEthernet)
	if err != nil || dropped != 0 || len(out) != 1 {
		t.Fatalf("IPv6 reassembly failed: err=%v dropped=%d out=%d", err, dropped, len(out))
	}
	p, err := wire.Parse(out[0], wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if p.IsFragment() || !p.IsIPv6() || !p.IsUDP() {
		t.Fatalf("unexpected rebuilt packet: fragment=%v ipv6=%v udp=%v", p.IsFragment(), p.IsIPv6(), p.IsUDP())
	}
	if !bytes.Equal(p.Payload(), []byte("0123456789ABCDEF")) {
		t.Fatalf("payload=%q", p.Payload())
	}
	if _, l4OK := p.VerifyChecksums(); !l4OK {
		t.Fatal("rebuilt IPv6 UDP checksum is invalid")
	}
}

func TestConflictingFragmentOverlapRejected(t *testing.T) {
	pieces := []piece{
		{offset: 0, data: []byte("abcdefgh"), more: true},
		{offset: 4, data: []byte("WXYZijkl"), more: false},
	}
	if _, ok := assemblePieces(pieces); ok {
		t.Fatal("conflicting overlapping fragments must not be reassembled")
	}
	pieces[1].data = []byte("efghijkl")
	if got, ok := assemblePieces(pieces); !ok || string(got) != "abcdefghijkl" {
		t.Fatalf("identical overlap should reassemble: ok=%v data=%q", ok, got)
	}
}

// Fragments whose offsets reach past the 65535-byte datagram limit cannot be
// described by the IP length field. They must be dropped, not emitted as a
// "whole" datagram whose wrapped length hides most of the payload.
func TestOversizedReassemblyIsDroppedNotWrapped(t *testing.T) {
	full := udpDatagram(1000, 2000, bytes.Repeat([]byte{0x5a}, 65620)) // 65628 bytes of IP payload
	frames := [][]byte{
		makeIPv4(7, 17, 0, true, full[:32768]),
		makeIPv4(7, 17, 32768, true, full[32768:65528]),
		makeIPv4(7, 17, 65528, false, full[65528:]),
	}
	out, dropped, err := ReassembleAll(frames, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 || dropped != 1 {
		for _, frame := range out {
			if p, perr := wire.Parse(frame, wire.LinkEthernet); perr == nil {
				t.Logf("emitted a %d-byte frame claiming a %d-byte UDP payload", len(frame), p.PayloadLen())
			}
		}
		t.Fatalf("out=%d dropped=%d, want the oversized set dropped", len(out), dropped)
	}
}

func TestReassembleAllIndexedSources(t *testing.T) {
	full := udpDatagram(1000, 2000, []byte("0123456789ABCDEF"))
	whole := makeIPv4(1, 17, 0, false, udpDatagram(1, 2, []byte("x")))
	frag0 := makeIPv4(42, 17, 0, true, full[:16])
	frag1 := makeIPv4(42, 17, 16, false, full[16:])
	orphan := makeIPv4(43, 17, 0, true, full[:16]) // never completed
	tail := makeIPv4(2, 17, 0, false, udpDatagram(3, 4, []byte("y")))

	frames := [][]byte{whole, frag1, orphan, frag0, tail}
	out, sources, dropped, err := ReassembleAllIndexed(frames, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	if len(out) != 3 || len(sources) != len(out) {
		t.Fatalf("got %d frames / %d sources, want 3/3", len(out), len(sources))
	}
	// Pass-throughs map to themselves; the datagram maps to frag0, which completed it.
	want := []int{0, 3, 4}
	for i := range want {
		if sources[i] != want[i] {
			t.Fatalf("sources = %v, want %v", sources, want)
		}
	}
	if !bytes.Equal(out[0], whole) || !bytes.Equal(out[2], tail) {
		t.Fatal("pass-through frames changed")
	}
	if p, err := wire.Parse(out[1], wire.LinkEthernet); err != nil || p.IsFragment() {
		t.Fatalf("output 1 is not a reassembled datagram: %v", err)
	}
}

// A stale incomplete set must not poison a later datagram that reuses the same
// IPv4 ID between the same hosts (16-bit IDs wrap on long captures).
func TestReusedIDStartsFreshBuffer(t *testing.T) {
	frames := [][]byte{
		makeIPv4(7, 17, 0, true, bytes.Repeat([]byte{0xaa}, 16)),  // stale, never completed
		makeIPv4(7, 17, 0, true, bytes.Repeat([]byte{0xbb}, 16)),  // new datagram, same ID
		makeIPv4(7, 17, 16, false, bytes.Repeat([]byte{0xbb}, 8)), // completes the new one
	}
	out, sources, dropped, err := ReassembleAllIndexed(frames, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || dropped != 1 {
		t.Fatalf("out=%d dropped=%d, want out=1 dropped=1", len(out), dropped)
	}
	if len(sources) != 1 || sources[0] != 2 {
		t.Fatalf("sources = %v, want [2]", sources)
	}
	p, err := wire.Parse(out[0], wire.LinkEthernet)
	if err != nil || p.IsFragment() {
		t.Fatalf("output is not a reassembled datagram: %v", err)
	}
	// The bytes form a UDP header, so skip the recomputed checksum at [6:8].
	got := append([]byte(nil), out[0][p.L3PayloadOffset():]...)
	if len(got) != 24 || !bytes.Equal(got[:6], bytes.Repeat([]byte{0xbb}, 6)) || !bytes.Equal(got[8:], bytes.Repeat([]byte{0xbb}, 16)) {
		t.Fatalf("reassembled payload = %x, want the second datagram's bytes", got)
	}
}

// Repeated copies of a first fragment whose last fragment never arrives must
// not make reassembly quadratic.
func TestDuplicateFirstFragmentsAreLinear(t *testing.T) {
	const n = 20000
	frag := makeIPv4(9, 17, 0, true, bytes.Repeat([]byte{0x11}, 1480))
	frames := make([][]byte, n)
	for i := range frames {
		frames[i] = frag
	}
	start := time.Now()
	out, dropped, err := ReassembleAll(frames, wire.LinkEthernet)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 || dropped != 1 {
		t.Fatalf("out=%d dropped=%d, want out=0 dropped=1", len(out), dropped)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("%d duplicate fragments took %v", n, elapsed)
	}
}

// A set that grows past maxPieces distinct fragments is dropped instead of
// being held and rescanned, and a later datagram with that ID still completes.
func TestFragmentPieceCapDropsSet(t *testing.T) {
	var frames [][]byte
	for k := 0; k < maxPieces; k++ {
		frames = append(frames, makeIPv4(11, 17, 8*k, true, make([]byte, 8)))
	}
	frames = append(frames, makeIPv4(11, 17, 0, true, make([]byte, 16))) // maxPieces+1
	full := udpDatagram(1000, 2000, []byte("0123456789ABCDEF"))
	frames = append(frames, makeIPv4(11, 17, 0, true, full[:16]), makeIPv4(11, 17, 16, false, full[16:]))
	out, sources, dropped, err := ReassembleAllIndexed(frames, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || dropped != 1 || sources[0] != len(frames)-1 {
		t.Fatalf("out=%d dropped=%d sources=%v, want the over-cap set dropped and the next datagram emitted", len(out), dropped, sources)
	}
}

// Fragments at one offset that keep growing (8, 16, 24, ... bytes) must not
// be kept and compared pairwise, which made reassembly cubic.
func TestGrowingSameOffsetFragmentsAreFast(t *testing.T) {
	const k = 4000
	data := bytes.Repeat([]byte{0x33}, 8*k)
	frames := make([][]byte, k)
	for i := range frames {
		frames[i] = makeIPv4(13, 17, 0, true, data[:8*(i+1)])
	}
	start := time.Now()
	out, dropped, err := ReassembleAll(frames, wire.LinkEthernet)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 || dropped != 1 {
		t.Fatalf("out=%d dropped=%d, want out=0 dropped=1", len(out), dropped)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("%d growing same-offset fragments took %v", k, elapsed)
	}
}

// Merging same-offset pieces keeps the union of their bytes and the final
// flag, whatever order they arrive in.
func TestSameOffsetPiecesMerge(t *testing.T) {
	full := udpDatagram(1000, 2000, []byte("0123456789ABCDEFGHIJKLMN")) // 32 bytes
	for _, order := range [][]int{{0, 1, 2}, {1, 0, 2}, {2, 0, 1}} {
		pool := [][]byte{
			makeIPv4(5, 17, 0, true, full[:8]),
			makeIPv4(5, 17, 0, true, full[:16]),
			makeIPv4(5, 17, 16, false, full[16:]),
		}
		var frames [][]byte
		for _, i := range order {
			frames = append(frames, pool[i])
		}
		out, dropped, err := ReassembleAll(frames, wire.LinkEthernet)
		if err != nil || dropped != 0 || len(out) != 1 {
			t.Fatalf("order %v: err=%v dropped=%d out=%d", order, err, dropped, len(out))
		}
		p, _ := wire.Parse(out[0], wire.LinkEthernet)
		if !bytes.Equal(p.Payload(), []byte("0123456789ABCDEFGHIJKLMN")) {
			t.Fatalf("order %v: payload=%q", order, p.Payload())
		}
	}
}
