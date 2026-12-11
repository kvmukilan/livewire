package livereplay

import (
	"context"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/backend"
	"github.com/kvmukilan/livewire/internal/engine"
	"github.com/kvmukilan/livewire/internal/pcapio"
	"github.com/kvmukilan/livewire/internal/units"
	"github.com/kvmukilan/livewire/internal/wire"
)

// downloadFlow builds a captured connection in which the client sends one
// request and the server answers with serverSegments data segments of
// segmentSize bytes each, the shape of a firmware or file download.
func downloadFlow(t *testing.T, serverSegments, segmentSize int) *engine.Flow {
	t.Helper()
	clientSeq, serverSeq := uint32(10000), uint32(50000)
	base := time.Unix(1700000000, 0)
	var recs []*pcapio.Record
	add := func(client bool, flags uint8, payload []byte) {
		data := make([]byte, 54+len(payload))
		copy(data[:12], []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1})
		binary.BigEndian.PutUint16(data[12:14], 0x0800)
		ip := data[14:34]
		ip[0], ip[8], ip[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(ip[2:4], uint16(40+len(payload)))
		src, dst := []byte{192, 0, 2, 10}, []byte{192, 0, 2, 20}
		sport, dport := uint16(41000), uint16(8080)
		seq, ack := clientSeq, serverSeq
		if !client {
			src, dst, sport, dport, seq, ack = dst, src, dport, sport, ack, seq
		}
		copy(ip[12:16], src)
		copy(ip[16:20], dst)
		tcp := data[34:]
		binary.BigEndian.PutUint16(tcp[:2], sport)
		binary.BigEndian.PutUint16(tcp[2:4], dport)
		binary.BigEndian.PutUint32(tcp[4:8], seq)
		if flags&wire.FlagACK != 0 {
			binary.BigEndian.PutUint32(tcp[8:12], ack)
		}
		tcp[12], tcp[13] = 5<<4, flags
		binary.BigEndian.PutUint16(tcp[14:16], 65535)
		copy(tcp[20:], payload)
		p, err := wire.Parse(data, wire.LinkEthernet)
		if err != nil {
			t.Fatal(err)
		}
		p.RecalcChecksums()
		recs = append(recs, &pcapio.Record{Time: base.Add(time.Duration(len(recs)) * time.Microsecond), Data: data, CapLen: len(data), OrigLen: len(data), LinkType: wire.LinkEthernet})
		n := uint32(len(payload))
		if flags&(wire.FlagSYN|wire.FlagFIN) != 0 {
			n++
		}
		if client {
			clientSeq += n
		} else {
			serverSeq += n
		}
	}
	add(true, wire.FlagSYN, nil)
	add(false, wire.FlagSYN|wire.FlagACK, nil)
	add(true, wire.FlagACK, nil)
	add(true, wire.FlagACK|wire.FlagPSH, []byte("GET /firmware.bin"))
	chunk := make([]byte, segmentSize)
	for i := 0; i < serverSegments; i++ {
		add(false, wire.FlagACK, chunk)
	}
	add(true, wire.FlagACK, nil)
	add(true, wire.FlagFIN|wire.FlagACK, nil)
	add(false, wire.FlagFIN|wire.FlagACK, nil)
	add(true, wire.FlagACK, nil)
	flows := engine.ExtractFlows(recs)
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	return flows[0]
}

// driveDownload replays f through the same drive path a live replay uses.
// A 30 s context deadline is only a safety net so a regression fails rather
// than hangs; every case here must end on its own long before that.
func driveDownload(t *testing.T, f *engine.Flow, r backend.Responder) (engine.Outcome, *backend.MockBackend) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b := backend.NewMock(r, wire.LinkEthernet, time.Unix(1700000000, 0))
	out, _, err := defaultRunDependencies().drive(ctx, f, engine.Options{Seed: 7}, engine.ConvConfig{}, b)
	if err != nil {
		t.Fatalf("drive: %v", err)
	}
	return out, b
}

// A long but healthy download must not be cut off: every received server
// segment costs a driver step, so a flow with more than 10,000 server
// segments used to abort with "exceeded 10000 steps" mid-transfer.
func TestDriveLargeDownloadReachesClose(t *testing.T) {
	f := downloadFlow(t, 12000, 100)
	out, b := driveDownload(t, f, engine.NewMockPeer(f, engine.BehaviorCompliant, engine.Options{Seed: 7}))
	if !out.Succeeded() {
		t.Fatalf("large download did not complete: phase=%s reason=%q", out.Phase, out.Reason)
	}
	if b.Received() < 12000 {
		t.Fatalf("expected at least 12000 server frames, got %d", b.Received())
	}
}

// mssPeer re-segments every server frame the wrapped peer emits into
// mss-byte segments, as a live device does for a download a host captured
// with TSO/GRO-coalesced segments.
type mssPeer struct {
	*engine.MockPeer
	mss int
}

func (m mssPeer) OnSend(frame []byte, now time.Time) [][]byte {
	var out [][]byte
	for _, f := range m.MockPeer.OnSend(frame, now) {
		p, err := wire.Parse(f, wire.LinkEthernet)
		if err != nil || p.PayloadLen() <= m.mss {
			out = append(out, f)
			continue
		}
		payload := append([]byte(nil), p.Payload()[:p.PayloadLen()]...)
		seq, flags := p.Seq(), p.Flags()
		for off := 0; off < len(payload); off += m.mss {
			end := min(off+m.mss, len(payload))
			p.SetSeq(seq.AddDelta(uint32(off)))
			if end < len(payload) {
				p.SetFlags(flags &^ (wire.FlagPSH | wire.FlagFIN))
			} else {
				p.SetFlags(flags)
			}
			out = append(out, p.RebuildWithPayload(payload[off:end]))
		}
	}
	return out
}

// The number of steps depends on how the live device segments its data, not
// on the capture's packet count: a 300 x 60 KB coalesced capture arrives as
// over 12,000 live frames and must still complete.
func TestDriveCoalescedDownloadReSegmentedLiveReachesClose(t *testing.T) {
	f := downloadFlow(t, 300, 60000)
	out, b := driveDownload(t, f, mssPeer{engine.NewMockPeer(f, engine.BehaviorCompliant, engine.Options{Seed: 7}), 1460})
	if !out.Succeeded() {
		t.Fatalf("coalesced download did not complete: phase=%s reason=%q", out.Phase, out.Reason)
	}
	if b.Received() < 12000 {
		t.Fatalf("expected the device to re-segment into at least 12000 frames, got %d", b.Received())
	}
}

// stalePeer delivers the start of the download, then answers every client
// frame with a duplicate of a segment the client already has: an in-tuple
// duplicate/ACK storm in which the virtual clock never advances, so no
// retransmit timer can fire and only the idle-step limit ends the replay.
type stalePeer struct {
	*engine.MockPeer
	stale []byte
}

func (s *stalePeer) OnSend(frame []byte, now time.Time) [][]byte {
	if s.stale != nil {
		return [][]byte{s.stale}
	}
	out := s.MockPeer.OnSend(frame, now)
	for _, f := range out {
		if p, err := wire.Parse(f, wire.LinkEthernet); err == nil && p.PayloadLen() > 0 {
			s.stale = append([]byte(nil), f...)
			return [][]byte{f, s.stale}
		}
	}
	return out
}

func TestDriveStuckPeerStopsAfterIdleSteps(t *testing.T) {
	f := downloadFlow(t, 10, 100)
	peer := &stalePeer{MockPeer: engine.NewMockPeer(f, engine.BehaviorCompliant, engine.Options{Seed: 7})}
	out, b := driveDownload(t, f, peer)
	if peer.stale == nil {
		t.Fatal("peer never reached the stuck state")
	}
	want := fmt.Sprintf("no progress in %d steps", maxIdleSteps)
	if !out.Aborted || out.Reason != want {
		t.Fatalf("stuck peer ended with phase=%s aborted=%v reason=%q, want %q", out.Phase, out.Aborted, out.Reason, want)
	}
	if got := b.Received(); got > maxIdleSteps+10 {
		t.Fatalf("stuck peer consumed %d frames, want at most %d", got, maxIdleSteps+10)
	}
}

// streamingPeer delivers the captured download but, instead of closing,
// answers every client frame with another 1000 bytes of in-order data: a
// device that streams without end. Each frame is accepted and acknowledged,
// so neither the idle count (before this fix) nor the retry budget ever ends
// the replay; data beyond the captured stream must not count as progress.
type streamingPeer struct {
	*engine.MockPeer
	template []byte // the withheld server FIN, reused as the data header
	next     uint32 // next server sequence number to stream
	frames   int
}

func (s *streamingPeer) OnSend(frame []byte, now time.Time) [][]byte {
	if s.template == nil {
		out := s.MockPeer.OnSend(frame, now)
		for i, f := range out {
			if p, err := wire.Parse(f, wire.LinkEthernet); err == nil && p.HasFlags(wire.FlagFIN) {
				s.template, s.next = append([]byte(nil), f...), p.Seq().Uint32()
				out = out[:i]
				break
			}
		}
		if s.template == nil {
			return out
		}
		return append(out, s.stream())
	}
	return [][]byte{s.stream()}
}

func (s *streamingPeer) stream() []byte {
	p, _ := wire.Parse(append([]byte(nil), s.template...), wire.LinkEthernet)
	p.SetFlags(wire.FlagACK | wire.FlagPSH)
	p.SetSeq(units.Seq(s.next))
	s.next += 1000
	s.frames++
	return p.RebuildWithPayload(make([]byte, 1000))
}

func TestDriveEndlesslyStreamingPeerStops(t *testing.T) {
	f := downloadFlow(t, 10, 100)
	peer := &streamingPeer{MockPeer: engine.NewMockPeer(f, engine.BehaviorCompliant, engine.Options{Seed: 7})}
	out, _ := driveDownload(t, f, peer)
	want := fmt.Sprintf("no progress in %d steps", maxIdleSteps)
	if !out.Aborted || out.Reason != want {
		t.Fatalf("streaming peer ended with phase=%s aborted=%v reason=%q, want %q", out.Phase, out.Aborted, out.Reason, want)
	}
	// The captured stream is 1,002 bytes; 64 KiB of slack is at most 66
	// frames of progress before the idle limit starts counting.
	if peer.frames > maxIdleSteps+100 {
		t.Fatalf("streaming peer sent %d frames, want at most %d", peer.frames, maxIdleSteps+100)
	}
}
