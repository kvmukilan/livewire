package engine

import (
	"testing"

	"github.com/kvmukilan/livewire/internal/units"
)

func TestServerProgressCapIsProportional(t *testing.T) {
	for _, tc := range []struct{ captured, want uint64 }{
		{0, 64 << 10},
		{1000, 1000 + 64<<10},
		{1 << 20, 2 << 20},
		{5 << 30, 10 << 30}, // over 4 GiB: no uint32 truncation
	} {
		c := &Conversation{capturedServerBytes: tc.captured}
		if got := c.serverProgressCap(); got != tc.want {
			t.Errorf("captured %d: cap %d, want %d", tc.captured, got, tc.want)
		}
	}
}

// Past 4 GiB of server data the progress mark must keep advancing up to the
// cap and then stay put, rather than wrapping and looking like new progress.
func TestProgressServerBytesMonotoneBeyond4GiB(t *testing.T) {
	c := &Conversation{capturedServerBytes: 5 << 30}
	var last uint64
	for _, delivered := range []uint64{1 << 30, 4<<30 - 1, 4 << 30, 4<<30 + 100, 9 << 30} {
		c.serverDelivered = delivered
		got := c.progress().serverBytes
		if got != delivered || got <= last {
			t.Fatalf("delivered %d: mark %d (previous %d)", delivered, got, last)
		}
		last = got
	}
	c.serverDelivered = 10 << 30
	capped := c.progress()
	if capped.serverBytes != 10<<30 {
		t.Fatalf("mark at cap = %d, want %d", capped.serverBytes, uint64(10<<30))
	}
	for _, delivered := range []uint64{10<<30 + 1, 12 << 30, 1 << 40} {
		c.serverDelivered = delivered
		if c.progress() != capped {
			t.Fatalf("delivered %d beyond the cap still changed the progress mark", delivered)
		}
	}
}

// serverDelivered counts in-order bytes across a sequence-number wrap and
// when a hole is later filled.
func TestReceiveRangeCountsDeliveredBytes(t *testing.T) {
	start := units.Seq(0xffffff00)
	c := &Conversation{serverRcvd: start}
	steps := []struct {
		from, to uint32 // offsets from start
		want     uint64
	}{
		{0, 0x80, 0x80},       // in order
		{0x100, 0x200, 0x80},  // beyond a hole (and past the wrap): not yet delivered
		{0x80, 0x100, 0x200},  // fills the hole: both ranges delivered
		{0x50, 0x150, 0x200},  // duplicate: nothing new
		{0x200, 0x300, 0x300}, // in order after the wrap
	}
	for _, s := range steps {
		if err := c.receiveRange(start.Add(s.from), start.Add(s.to)); err != nil {
			t.Fatal(err)
		}
		if c.serverDelivered != s.want {
			t.Fatalf("after [%#x,%#x): delivered %#x, want %#x", s.from, s.to, c.serverDelivered, s.want)
		}
	}
}
