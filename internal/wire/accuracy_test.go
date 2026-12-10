package wire

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// Segmentation-offload captures record an IP length of zero; the payload must
// still be read from the frame instead of being reported as empty.
func TestZeroIPLengthFromSegmentationOffloadKeepsPayload(t *testing.T) {
	payload := bytes.Repeat([]byte("offload!"), 300)
	for _, tc := range []struct {
		name     string
		src, dst string
		lenOff   int // offset of the length field inside the IP header
	}{
		{"IPv4", "192.0.2.1", "192.0.2.2", 2},
		{"IPv6", "2001:db8::1", "2001:db8::2", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := buildTCP(t, tcpSpec{src: netip.MustParseAddr(tc.src), dst: netip.MustParseAddr(tc.dst), sport: 1200, dport: 502, seq: 1, flags: FlagACK | FlagPSH, window: 4096, payload: payload})
			binary.BigEndian.PutUint16(frame[14+tc.lenOff:14+tc.lenOff+2], 0)
			p := mustParse(t, frame)
			if !p.IsTCP() || p.PayloadLen() != len(payload) || !bytes.Equal(p.Payload(), payload) {
				t.Fatalf("payload length=%d, want %d", p.PayloadLen(), len(payload))
			}
			if p.SegmentLen() != uint32(len(payload)) {
				t.Fatalf("segment length=%d", p.SegmentLen())
			}
		})
	}
}

// The accumulator must keep its end-around carries on regions larger than
// 128 KiB, which a 32-bit sum of 16-bit words would otherwise overflow.
func TestChecksumOfLargeRegionKeepsCarries(t *testing.T) {
	region := bytes.Repeat([]byte{0xff}, 200_000)
	if got := l4Checksum(0, region); got != 0 {
		t.Fatalf("checksum of all-ones region = 0x%04x, want 0", got)
	}
	region[len(region)-1] = 0xfe
	if got := l4Checksum(0, region); got != 1 {
		t.Fatalf("checksum = 0x%04x, want 0x0001", got)
	}
}

// In a non-first IPv6 fragment the bytes after the Fragment header are
// datagram payload, even when the first fragment continued with an extension
// header there.
func TestNonFirstIPv6FragmentPayloadIsNotParsedAsExtensionHeader(t *testing.T) {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], etherIPv6)
	ip := make([]byte, 40)
	ip[0] = 0x60
	ip[6] = ext6Fragment
	ip[7] = 64
	src, dst := netip.MustParseAddr("2001:db8::1").As16(), netip.MustParseAddr("2001:db8::2").As16()
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	fragment := make([]byte, 8)
	fragment[0] = ext6DestOpts // the first fragment continues with destination options
	binary.BigEndian.PutUint16(fragment[2:4], uint16(1024/8)<<3)
	binary.BigEndian.PutUint32(fragment[4:8], 99)
	data := bytes.Repeat([]byte{0xff}, 16) // would read as a 2048-byte extension header
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(fragment)+len(data)))
	frame := append(append(append(eth, ip...), fragment...), data...)

	p, err := Parse(frame, LinkEthernet)
	if err != nil {
		t.Fatalf("non-first fragment rejected: %v", err)
	}
	_, offset, more, next, headerOff, _, ok := p.IPv6Fragment()
	if !ok || offset != 1024 || more || next != ext6DestOpts || headerOff != 54 || p.L3PayloadOffset() != 62 {
		t.Fatalf("offset=%d more=%v next=%d headerOff=%d payloadOff=%d ok=%v", offset, more, next, headerOff, p.L3PayloadOffset(), ok)
	}
}

// A fragment's transport checksum covers bytes in its sibling fragments. It
// must not be recomputed over the fragment alone, nor reported as wrong.
func TestFragmentKeepsWholeDatagramTransportChecksum(t *testing.T) {
	for _, tc := range []struct{ name, src, dst string }{
		{"IPv4", "192.0.2.1", "198.51.100.2"},
		{"IPv6", "2001:db8::1", "2001:db8::2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full := buildTCP(t, tcpSpec{src: netip.MustParseAddr(tc.src), dst: netip.MustParseAddr(tc.dst), sport: 1200, dport: 80, seq: 10, flags: FlagACK, window: 4096, payload: bytes.Repeat([]byte("fragment"), 8)})
			mustParse(t, full).RecalcChecksums()
			fragments := splitTCPTestFragments(t, full)
			for i, fragment := range fragments {
				if ipOK, transportOK := mustParse(t, fragment).VerifyChecksums(); !ipOK || !transportOK {
					t.Fatalf("fragment %d reported ip=%v transport=%v", i, ipOK, transportOK)
				}
				mustParse(t, fragment).RecalcChecksums()
			}
			if ipOK, transportOK := mustParse(t, joinTCPTestFragments(t, fragments)).VerifyChecksums(); !ipOK || !transportOK {
				t.Fatalf("after RecalcChecksums on fragments: ip=%v transport=%v", ipOK, transportOK)
			}
		})
	}
}
