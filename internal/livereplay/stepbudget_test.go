package livereplay

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/backend"
	"github.com/kvmukilan/livewire/internal/engine"
	"github.com/kvmukilan/livewire/internal/pcapio"
	"github.com/kvmukilan/livewire/internal/wire"
)

// downloadFlow builds a captured connection in which the client sends one
// request and the server answers with serverSegments data segments, the shape
// of a firmware or file download.
func downloadFlow(t *testing.T, serverSegments int) *engine.Flow {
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
	chunk := make([]byte, 100)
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

// A long but healthy download must not be cut off by a fixed step cap: every
// received server segment costs a driver step, so a flow with more than 10,000
// server segments used to abort with "exceeded 10000 steps" mid-transfer.
func TestDriveLargeDownloadReachesClose(t *testing.T) {
	f := downloadFlow(t, 12000)
	opts := engine.Options{Seed: 7}
	peer := engine.NewMockPeer(f, engine.BehaviorCompliant, opts)
	b := backend.NewMock(peer, wire.LinkEthernet, time.Unix(1700000000, 0))
	out, _, err := defaultRunDependencies().drive(context.Background(), f, opts, engine.ConvConfig{}, b)
	if err != nil || !out.Succeeded() {
		t.Fatalf("large download did not complete: phase=%s aborted=%v reason=%q err=%v", out.Phase, out.Aborted, out.Reason, err)
	}
	if b.Received() < 12000 {
		t.Fatalf("expected at least 12000 server frames, got %d", b.Received())
	}
}

// floodBackend models a peer that never lets the conversation progress: every
// receive returns an unrelated frame, so the virtual clock never advances and
// no timer can fire. Only the step budget can end the loop.
type floodBackend struct {
	*backend.MockBackend
	frame []byte
}

func (f *floodBackend) Recv(buf []byte, _ time.Duration) (int, bool, error) {
	return copy(buf, f.frame), true, nil
}

func TestDriveStuckPeerStillTerminates(t *testing.T) {
	f := downloadFlow(t, 10)
	opts := engine.Options{Seed: 7}
	b := &floodBackend{MockBackend: backend.NewMock(engine.NewMockPeer(f, engine.BehaviorCompliant, opts), wire.LinkEthernet, time.Unix(1700000000, 0))}
	// An unrelated connection's frame: same hosts, different ports.
	b.frame = append([]byte(nil), f.Packets[1].Rec.Data...)
	p, err := wire.Parse(b.frame, wire.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	p.SetSrcPort(9)
	p.SetDstPort(9)
	p.RecalcChecksums()

	done := make(chan engine.Outcome, 1)
	go func() {
		out, _, _ := defaultRunDependencies().drive(context.Background(), f, opts, engine.ConvConfig{}, b)
		done <- out
	}()
	select {
	case out := <-done:
		if !out.Aborted || !strings.Contains(out.Reason, "exceeded") {
			t.Fatalf("stuck peer ended with phase=%s aborted=%v reason=%q, want a step-budget abort", out.Phase, out.Aborted, out.Reason)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("stuck peer was never bounded by the step budget")
	}
}
