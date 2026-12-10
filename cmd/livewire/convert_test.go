package main

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/pcapio"
	"github.com/kvmukilan/livewire/internal/wire"
)

func readAllRecords(t *testing.T, path string) []*pcapio.Record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapio.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var recs []*pcapio.Record
	for {
		rec, err := r.Read()
		if err != nil {
			break
		}
		recs = append(recs, rec)
	}
	return recs
}

func TestConvertReassembleExampleKeepsTimestamps(t *testing.T) {
	in := filepath.Join("..", "..", "examples", "modbus-session.pcap")
	out := filepath.Join(t.TempDir(), "out.pcap")
	if err := cmdConvert([]string{"-reassemble", "-in", in, "-o", out}); err != nil {
		t.Fatalf("convert -reassemble: %v", err)
	}
	want := readAllRecords(t, in)
	got := readAllRecords(t, out)
	if len(want) == 0 || len(got) != len(want) {
		t.Fatalf("packet count: got %d, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].Time.Equal(want[i].Time) {
			t.Fatalf("record %d time %v, want %v", i, got[i].Time, want[i].Time)
		}
	}
}

// fragIPv4 builds an Ethernet/IPv4 fragment carrying payload at fragOff.
func fragIPv4(id uint16, fragOff int, mf bool, payload []byte) []byte {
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
	ip[9] = 17
	sa := netip.MustParseAddr("10.0.0.1").As4()
	da := netip.MustParseAddr("10.0.0.2").As4()
	copy(ip[12:16], sa[:])
	copy(ip[16:20], da[:])
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	return append(append(eth, ip...), payload...)
}

func TestConvertReassembleFragmentedTimestamps(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "frag.pcap")
	udp := make([]byte, 24)
	binary.BigEndian.PutUint16(udp[0:2], 1000)
	binary.BigEndian.PutUint16(udp[2:4], 2000)
	binary.BigEndian.PutUint16(udp[4:6], 24)
	copy(udp[8:], "0123456789ABCDEF")
	base := time.Unix(1600000000, 123456789).UTC()
	frames := [][]byte{
		ethTCP("10.0.0.1", "10.0.0.2", 1, 2, 3, 4, wire.FlagSYN, nil),
		fragIPv4(7, 0, true, udp[:16]),
		fragIPv4(7, 16, false, udp[16:]),
		ethTCP("10.0.0.2", "10.0.0.1", 2, 1, 5, 4, wire.FlagSYN|wire.FlagACK, nil),
	}
	f, err := os.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapio.NewWriter(f, wire.LinkEthernet, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, fr := range frames {
		rec := &pcapio.Record{Time: base.Add(time.Duration(i) * time.Second), Data: fr, CapLen: len(fr), OrigLen: len(fr), LinkType: wire.LinkEthernet}
		if err := w.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	f.Close()

	out := filepath.Join(dir, "out.pcap")
	if err := cmdConvert([]string{"-reassemble", "-in", in, "-o", out}); err != nil {
		t.Fatalf("convert -reassemble: %v", err)
	}
	got := readAllRecords(t, out)
	if len(got) != 3 {
		t.Fatalf("packet count: got %d, want 3", len(got))
	}
	// The reassembled datagram takes the time of the fragment that completed it.
	wantTimes := []time.Time{base, base.Add(2 * time.Second), base.Add(3 * time.Second)}
	for i, want := range wantTimes {
		if !got[i].Time.Equal(want) {
			t.Fatalf("record %d time %v, want %v", i, got[i].Time, want)
		}
	}
	p, err := wire.Parse(got[1].Data, wire.LinkEthernet)
	if err != nil || p.IsFragment() || len(got[1].Data) != 14+20+24 {
		t.Fatalf("record 1 not a whole datagram: err=%v len=%d", err, len(got[1].Data))
	}
}
