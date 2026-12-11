// Package ipreasm reassembles fragmented IPv4 and IPv6 datagrams into whole
// ones. Only
// the first fragment carries the transport header; the rest are payload at an
// offset. livewire stitches them back together before the engine or a
// dissector sees a segment. Runs offline over a capture.
package ipreasm

import (
	"bytes"
	"encoding/binary"
	"sort"

	"github.com/kvmukilan/livewire/internal/wire"
)

// maxIPLength is the largest value the IPv4 total-length and IPv6
// payload-length fields can hold.
const maxIPLength = 0xffff

// maxPieces caps the distinct fragments held for one datagram. A real datagram
// needs at most 8192 (65535 bytes in 8-byte fragments); a set that grows past
// this is hostile or corrupt and is dropped instead of held and rescanned.
const maxPieces = 8192

type fragKey struct {
	src, dst [16]byte
	id       uint16
	proto    uint8
}

type frag6Key struct {
	src, dst [16]byte
	id       uint32
	next     uint8
}

type piece struct {
	offset int
	data   []byte
	more   bool
}

// pieceSet holds one datagram's fragments sorted by offset, at most one per
// offset, and whether a final (MF clear) fragment has arrived.
type pieceSet struct {
	pieces  []piece
	sawLast bool
}

type addResult int

const (
	pieceAdded addResult = iota
	pieceDuplicate
	pieceConflict
)

// add inserts pc. A piece at an offset already held is merged into the held
// one when their overlapping bytes agree: the longer data is kept and MF is
// cleared if either had it clear, which covers exactly the bytes assembly
// would take from both. Merging keeps one piece per offset, so repeated or
// growing fragments at one offset cost one comparison each. A merge that
// changes nothing is a duplicate. Overlapping bytes that differ are a
// conflict: the set cannot belong to the same datagram, and nothing changes.
func (s *pieceSet) add(pc piece) addResult {
	i := sort.Search(len(s.pieces), func(i int) bool { return s.pieces[i].offset >= pc.offset })
	if i < len(s.pieces) && s.pieces[i].offset == pc.offset {
		held := &s.pieces[i]
		n := min(len(held.data), len(pc.data))
		if !bytes.Equal(held.data[:n], pc.data[:n]) {
			return pieceConflict
		}
		changed := false
		if len(pc.data) > len(held.data) {
			held.data = pc.data
			changed = true
		}
		if held.more && !pc.more {
			held.more = false
			s.sawLast = true
			changed = true
		}
		if !changed {
			return pieceDuplicate
		}
		return pieceAdded
	}
	s.pieces = append(s.pieces, piece{})
	copy(s.pieces[i+1:], s.pieces[i:])
	s.pieces[i] = pc
	if !pc.more {
		s.sawLast = true
	}
	return pieceAdded
}

// ready reports whether assembly can succeed on coverage alone: a final piece
// has arrived and the held pieces cover a contiguous range from offset 0. It
// does not copy bytes, so it is cheap to call on every new piece.
func (s *pieceSet) ready() bool {
	if !s.sawLast || len(s.pieces) == 0 || s.pieces[0].offset != 0 {
		return false
	}
	next := 0
	for _, pc := range s.pieces {
		if pc.offset > next {
			return false
		}
		next = max(next, pc.offset+len(pc.data))
	}
	return true
}

type buffer struct {
	pieceSet
	l2ip  []byte // L2 + IP header from the offset-0 fragment
	l3Off int
	ihl   int
	link  wire.LinkType
}

type buffer6 struct {
	pieceSet
	prefix          []byte // L2 + IPv6 + unfragmentable extension headers
	l3Off           int
	previousNextOff int
	next            uint8
	link            wire.LinkType
}

// ReassembleAll returns the reassembled and pass-through frames. Non-fragments
// pass through in place; a datagram is emitted when its final fragment arrives.
// Fragment sets still incomplete at the end are dropped and counted in dropped.
// So is a set that can never complete: one whose fragments conflict, that
// exceeds maxPieces fragments or the 65535-byte limit, or that a new datagram
// reusing its ID replaces. Exact duplicate fragments are ignored.
func ReassembleAll(frames [][]byte, link wire.LinkType) (out [][]byte, dropped int, err error) {
	out, _, dropped, err = ReassembleAllIndexed(frames, link)
	return out, dropped, err
}

// ReassembleAllIndexed is ReassembleAll that also reports, for each output
// frame, the index in frames of the input that produced it: the frame itself
// for a pass-through, or the fragment that completed the datagram. Callers use
// it to carry per-frame metadata such as capture timestamps across reassembly.
func ReassembleAllIndexed(frames [][]byte, link wire.LinkType) (out [][]byte, sources []int, dropped int, err error) {
	bufs := map[fragKey]*buffer{}
	bufs6 := map[frag6Key]*buffer6{}
	for i, frame := range frames {
		p, perr := wire.Parse(frame, link)
		if perr != nil || !p.IsFragment() {
			out = append(out, frame) // pass through untouched
			sources = append(sources, i)
			continue
		}
		if p.IsIPv6() {
			id, offset, more, next, headerOff, previousNextOff, ok := p.IPv6Fragment()
			if !ok {
				out = append(out, frame)
				sources = append(sources, i)
				continue
			}
			key := frag6Key{src: p.SrcIP().As16(), dst: p.DstIP().As16(), id: id, next: next}
			start := headerOff + 8
			end := p.L3Offset() + 40 + int(binary.BigEndian.Uint16(frame[p.L3Offset()+4:p.L3Offset()+6]))
			if end > len(frame) {
				end = len(frame)
			}
			if start > end {
				start = end
			}
			pc := piece{offset: offset, data: append([]byte(nil), frame[start:end]...), more: more}
			b := bufs6[key]
			if b != nil {
				switch b.add(pc) {
				case pieceDuplicate:
					continue
				case pieceConflict:
					// A different datagram reusing the ID: the old set can
					// never complete, so drop it and start afresh.
					dropped++
					b = nil
				}
			}
			if b == nil {
				b = &buffer6{l3Off: p.L3Offset(), previousNextOff: previousNextOff, next: next, link: link}
				b.add(pc)
				bufs6[key] = b
			}
			if offset == 0 && b.prefix == nil {
				b.prefix = append([]byte(nil), frame[:headerOff]...)
				b.previousNextOff = previousNextOff
			}
			if len(b.pieces) > maxPieces {
				delete(bufs6, key)
				dropped++
				continue
			}
			if !b.ready() {
				continue
			}
			delete(bufs6, key)
			whole, complete := b.tryAssemble()
			if !complete {
				dropped++ // conflicting overlap or oversized: can never complete
				continue
			}
			out = append(out, whole)
			sources = append(sources, i)
			continue
		}
		key := v4Key(p)
		pc := piece{offset: p.FragmentOffset(), data: fragmentPayload(p, frame), more: p.MoreFragments()}
		b := bufs[key]
		if b != nil {
			switch b.add(pc) {
			case pieceDuplicate:
				continue
			case pieceConflict:
				// A different datagram reusing the ID (16-bit IDs wrap): the
				// old set can never complete, so drop it and start afresh.
				dropped++
				b = nil
			}
		}
		if b == nil {
			b = &buffer{link: link, l3Off: p.L3Offset(), ihl: p.L3HeaderLen()}
			b.add(pc)
			bufs[key] = b
		}
		// The offset-0 fragment donates the L2+IP header for the rebuild.
		if p.FragmentOffset() == 0 && b.l2ip == nil {
			hdrEnd := p.L3Offset() + p.L3HeaderLen()
			b.l2ip = append([]byte(nil), frame[:hdrEnd]...)
			b.l3Off = p.L3Offset()
			b.ihl = p.L3HeaderLen()
		}
		if len(b.pieces) > maxPieces {
			delete(bufs, key)
			dropped++
			continue
		}
		if !b.ready() {
			continue
		}
		delete(bufs, key)
		whole, ok := b.tryAssemble()
		if !ok {
			dropped++ // conflicting overlap or oversized: can never complete
			continue
		}
		out = append(out, whole)
		sources = append(sources, i)
	}
	dropped += len(bufs) + len(bufs6)
	return out, sources, dropped, nil
}

func (b *buffer6) tryAssemble() ([]byte, bool) {
	payload, ok := assemblePieces(b.pieces)
	if !ok || b.prefix == nil {
		return nil, false
	}
	// IPv6 payload length includes unfragmentable extension headers after the
	// fixed 40-byte header plus the reassembled fragmentable payload.
	ext := len(b.prefix) - (b.l3Off + 40)
	if ext+len(payload) > maxIPLength {
		return nil, false // no 16-bit length can describe it; never emit a wrapped one
	}
	frame := append(append([]byte(nil), b.prefix...), payload...)
	frame[b.previousNextOff] = b.next
	binary.BigEndian.PutUint16(frame[b.l3Off+4:b.l3Off+6], uint16(ext+len(payload)))
	if p, err := wire.Parse(frame, b.link); err == nil {
		p.RecalcChecksums()
		return p.Buf, true
	}
	return frame, true
}

func assemblePieces(pieces []piece) ([]byte, bool) {
	if len(pieces) == 0 {
		return nil, false
	}
	ps := append([]piece(nil), pieces...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].offset < ps[j].offset })
	if ps[0].offset != 0 {
		return nil, false
	}
	var payload []byte
	next := 0
	sawLast := false
	for _, pc := range ps {
		if pc.offset > next {
			return nil, false
		}
		if pc.offset < next {
			trim := next - pc.offset
			overlap := trim
			if overlap > len(pc.data) {
				overlap = len(pc.data)
			}
			if pc.offset+overlap > len(payload) || !bytes.Equal(payload[pc.offset:pc.offset+overlap], pc.data[:overlap]) {
				return nil, false // ambiguous/conflicting overlap is unsafe to replay semantically
			}
			if trim >= len(pc.data) {
				if !pc.more {
					sawLast = true
				}
				continue
			}
			pc.data = pc.data[trim:]
		}
		payload = append(payload, pc.data...)
		next += len(pc.data)
		if !pc.more {
			sawLast = true
		}
	}
	return payload, sawLast
}

func v4Key(p *wire.Packet) fragKey {
	return fragKey{src: p.SrcIP().As16(), dst: p.DstIP().As16(), id: p.FragmentID(), proto: p.Proto()}
}

// fragmentPayload returns the IP payload bytes this fragment carries.
func fragmentPayload(p *wire.Packet, frame []byte) []byte {
	start := p.L3PayloadOffset()
	total := int(binary.BigEndian.Uint16(frame[p.L3Offset()+2 : p.L3Offset()+4]))
	end := p.L3Offset() + total
	if end > len(frame) {
		end = len(frame)
	}
	if start > end {
		start = end
	}
	return append([]byte(nil), frame[start:end]...)
}

// tryAssemble returns the reassembled frame once the set is complete: a piece at
// offset 0, contiguous coverage, and a final piece with MF clear.
func (b *buffer) tryAssemble() ([]byte, bool) {
	if b.l2ip == nil {
		return nil, false // never saw the first fragment
	}
	payload, ok := assemblePieces(b.pieces)
	if !ok {
		return nil, false
	}

	// Fix IP total length, clear flags/offset, recompute checksums.
	total := b.ihl + len(payload)
	if total > maxIPLength {
		// Fragments reaching past the 65535-byte datagram limit ("ping of
		// death"). A wrapped length would present a truncated datagram as whole.
		return nil, false
	}
	frame := append(append([]byte(nil), b.l2ip...), payload...)
	binary.BigEndian.PutUint16(frame[b.l3Off+2:b.l3Off+4], uint16(total))
	frame[b.l3Off+6], frame[b.l3Off+7] = 0, 0
	if p, err := wire.Parse(frame, b.link); err == nil {
		p.RecalcChecksums()
		return p.Buf, true
	}
	return frame, true
}

// CountFragments reports how many frames in a capture are IP fragments, for a
// summary line in `info`.
func CountFragments(frames [][]byte, link wire.LinkType) int {
	n := 0
	for _, frame := range frames {
		if p, err := wire.Parse(frame, link); err == nil && p.IsFragment() {
			n++
		}
	}
	return n
}
