package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// vlanFrame builds an Ethernet frame of length n whose ethertype field and the
// following words carry the given tag TPIDs, then an IPv4 ethertype, padded
// or truncated to n bytes.
func vlanFrame(n int, tpids ...uint16) []byte {
	full := make([]byte, 12, 64)
	for i := range full {
		full[i] = byte(i + 1)
	}
	for i, tpid := range tpids {
		full = binary.BigEndian.AppendUint16(full, tpid)
		full = binary.BigEndian.AppendUint16(full, uint16(100+i))
	}
	full = binary.BigEndian.AppendUint16(full, 0x0800)
	for len(full) < n {
		full = append(full, 0xee)
	}
	return full[:n]
}

// StripVLANs must never panic on a frame truncated inside a tag (a runt or a
// snaplen-truncated capture); such frames are returned unchanged.
func TestStripVLANsTruncatedTags(t *testing.T) {
	for _, tpids := range [][]uint16{
		{etherVLAN}, {etherQinQ},
		{etherQinQ, etherVLAN}, {etherVLAN, etherVLAN},
	} {
		complete := 14 + 4*len(tpids) // every tag plus the inner ethertype
		for n := 14; n <= complete+2; n++ {
			in := vlanFrame(n, tpids...)
			orig := append([]byte(nil), in...)
			var out []byte
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("tpids %04x len %d: panic: %v", tpids, n, r)
					}
				}()
				out = StripVLANs(in)
			}()
			if !bytes.Equal(in, orig) {
				t.Fatalf("tpids %04x len %d: input modified", tpids, n)
			}
			if n < complete {
				if !bytes.Equal(out, orig) {
					t.Fatalf("tpids %04x len %d: truncated frame changed: % x", tpids, n, out)
				}
				continue
			}
			want := append(append([]byte(nil), orig[:12]...), orig[12+4*len(tpids):]...)
			if !bytes.Equal(out, want) {
				t.Fatalf("tpids %04x len %d: got % x, want % x", tpids, n, out, want)
			}
			if et := binary.BigEndian.Uint16(out[12:14]); et != 0x0800 {
				t.Fatalf("tpids %04x len %d: ethertype after strip = %04x", tpids, n, et)
			}
		}
	}
}

func TestStripVLANsUntaggedAndShort(t *testing.T) {
	for n := 0; n <= 16; n++ {
		in := vlanFrame(n)
		if out := StripVLANs(in); !bytes.Equal(out, in) {
			t.Fatalf("len %d: untagged/short frame changed", n)
		}
	}
}
