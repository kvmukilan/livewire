package wire

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestFragmentEditCarriesEditsIntoTransportChecksum(t *testing.T) {
	for _, tc := range []struct{ name, src, dst, newSrc string }{
		{"IPv4", "192.0.2.1", "198.51.100.2", "203.0.113.77"},
		{"IPv6", "2001:db8::1", "2001:db8::2", "2001:db8:9::77"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full := buildTCP(t, tcpSpec{src: netip.MustParseAddr(tc.src), dst: netip.MustParseAddr(tc.dst), sport: 1200, dport: 80, seq: 10, ack: 500, flags: FlagACK, window: 4096, payload: bytes.Repeat([]byte("fragment"), 8)})
			mustParse(t, full).RecalcChecksums()
			if _, ok := mustParse(t, full).BeginFragmentEdit(); ok {
				t.Fatal("a whole datagram was treated as a fragment")
			}
			fragments := splitTCPTestFragments(t, full)
			for _, fragment := range fragments {
				p := mustParse(t, fragment)
				edit, ok := p.BeginFragmentEdit()
				if !ok {
					t.Fatal("fragment not recognised")
				}
				p.SetSrcIP(netip.MustParseAddr(tc.newSrc))
				p.SetDstPort(8080)
				p.SetSeq(p.Seq().Add(0xfffffff0))
				p.SetTTL(9)
				edit.Finish()
			}
			p := mustParse(t, joinTCPTestFragments(t, fragments))
			if p.SrcIP() != netip.MustParseAddr(tc.newSrc) || p.DstPort() != 8080 || p.Seq().Uint32() != 10+0xfffffff0 {
				t.Fatalf("edits lost: %s %d %d", p.SrcIP(), p.DstPort(), p.Seq().Uint32())
			}
			if ipOK, transportOK := p.VerifyChecksums(); !ipOK || !transportOK {
				t.Fatalf("reassembled checksums ip=%v transport=%v", ipOK, transportOK)
			}
		})
	}
}
