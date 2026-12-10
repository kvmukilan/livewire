package pcapio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/wire"
)

// A pcapng interface snaplen of zero means "no limit" (pcapng spec, IDB), and
// libpcap reads a classic header snaplen of zero the same way.
func TestZeroSnaplenMeansNoLimit(t *testing.T) {
	data := []byte{0xde, 0xad, 0xbe, 0xef, 0x01}
	t.Run("pcapng", func(t *testing.T) {
		raw := buildMinimalPcapng(1600000000, 5, data)
		binary.LittleEndian.PutUint32(raw[28+12:28+16], 0) // IDB snaplen
		capture, err := Load(bytes.NewReader(raw), Limits{})
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if len(capture.Records) != 1 || !bytes.Equal(capture.Records[0].Data, data) {
			t.Fatalf("records=%+v", capture.Records)
		}
	})
	t.Run("pcapng simple packet", func(t *testing.T) {
		raw := buildMinimalPcapng(1, 0, []byte{1})[:60]
		binary.LittleEndian.PutUint32(raw[28+12:28+16], 0)
		body := make([]byte, 4)
		binary.LittleEndian.PutUint32(body, uint32(len(data)))
		raw = append(raw, ngTestBlock(ngBlockSPB, append(body, data...))...)
		capture, err := Load(bytes.NewReader(raw), Limits{})
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if len(capture.Records) != 1 || !bytes.Equal(capture.Records[0].Data, data) {
			t.Fatalf("records=%+v", capture.Records)
		}
	})
	t.Run("pcapng still bounded", func(t *testing.T) {
		raw := buildMinimalPcapng(1, 0, make([]byte, 64))
		binary.LittleEndian.PutUint32(raw[28+12:28+16], 0)
		if _, err := Load(bytes.NewReader(raw), Limits{MaxRecordBytes: 32}); err == nil {
			t.Fatal("record above the configured limit accepted")
		}
	})
	t.Run("classic", func(t *testing.T) {
		raw := classicHeader(0)
		record := make([]byte, 16)
		binary.LittleEndian.PutUint32(record[0:4], 1600000000)
		binary.LittleEndian.PutUint32(record[8:12], uint32(len(data)))
		binary.LittleEndian.PutUint32(record[12:16], uint32(len(data)))
		raw = append(append(raw, record...), data...)
		capture, err := Load(bytes.NewReader(raw), Limits{})
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if len(capture.Records) != 1 || !bytes.Equal(capture.Records[0].Data, data) {
			t.Fatalf("records=%+v", capture.Records)
		}
		oversized := make([]byte, 16)
		binary.LittleEndian.PutUint32(oversized[8:12], 64)
		binary.LittleEndian.PutUint32(oversized[12:16], 64)
		r, err := NewReaderWithLimits(bytes.NewReader(append(classicHeader(0), oversized...)), Limits{MaxRecordBytes: 32})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Read(); !errors.Is(err, ErrLimit) {
			t.Fatalf("oversized record error=%v", err)
		}
	})
}

// A Simple Packet Block belongs to interface 0. With no interface described
// its packet bytes cannot be attributed; it must not load as an empty packet.
func TestSimplePacketWithoutInterfaceIsRejected(t *testing.T) {
	raw := buildMinimalPcapng(1, 0, []byte{1})[:28] // section header only
	body := make([]byte, 8)
	binary.LittleEndian.PutUint32(body[:4], 3)
	copy(body[4:], []byte{1, 2, 3})
	raw = append(raw, ngTestBlock(ngBlockSPB, body)...)
	capture, err := Load(bytes.NewReader(raw), Limits{})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("records=%+v err=%v, want ErrInvalid", capture.Records, err)
	}
}

// The writer's default interface must admit every frame livewire itself
// captures (the Npcap backend captures up to 65536 bytes) so that its own
// output loads again.
func TestNgWriterDefaultSnaplenRoundTripsLargeFrames(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewNgWriter(&buf, []NgInterface{{LinkType: wire.LinkEthernet}})
	if err != nil {
		t.Fatal(err)
	}
	frame := bytes.Repeat([]byte{0xab}, 65536)
	if err := w.Write(&Record{Time: time.Unix(1_700_000_000, 0), Data: frame}); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	capture, err := Load(bytes.NewReader(buf.Bytes()), Limits{})
	if err != nil {
		t.Fatalf("livewire cannot load its own pcapng: %v", err)
	}
	if len(capture.Records) != 1 || !bytes.Equal(capture.Records[0].Data, frame) {
		t.Fatalf("records=%d", len(capture.Records))
	}
}
