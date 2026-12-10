package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kvmukilan/livewire/internal/pcapio"
	"github.com/kvmukilan/livewire/internal/wire"
)

// assertNoOutput checks that a failed rewrite left neither the output nor a
// temporary artifact behind.
func assertNoOutput(t *testing.T, dir, out string) {
	t.Helper()
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("output %s exists after a rejected rewrite (stat err %v)", out, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), filepath.Base(out)) {
			t.Fatalf("leftover artifact %s after a rejected rewrite", e.Name())
		}
	}
}

func TestRewriteRejectsOutOfRangeEditFlags(t *testing.T) {
	src := t.TempDir()
	in := writeHandshakePcap(t, src)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"ttl too large", []string{"-ttl", "256"}, "-ttl"},
		{"ttl negative", []string{"-ttl", "-7"}, "-ttl"},
		{"vlan-add too large", []string{"-vlan-add", "5000"}, "-vlan-add"},
		{"vlan-add reserved 4095", []string{"-vlan-add", "4095"}, "-vlan-add"},
		{"vlan-add negative", []string{"-vlan-add", "-2"}, "-vlan-add"},
		{"vlan-pcp too large", []string{"-vlan-add", "5", "-vlan-pcp", "9"}, "-vlan-pcp"},
		{"vlan-pcp negative", []string{"-vlan-add", "5", "-vlan-pcp", "-1"}, "-vlan-pcp"},
		{"tcp-seq-shift too large", []string{"-tcp-seq-shift", "4294967296"}, "-tcp-seq-shift"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out.pcap")
			err := cmdRewrite(append([]string{"-in", in, "-o", out}, tc.args...))
			if err == nil {
				t.Fatalf("rewrite %v succeeded; want a range error", tc.args)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
			assertNoOutput(t, dir, out)
		})
	}
}

func TestRewriteAcceptsBoundaryEditFlags(t *testing.T) {
	src := t.TempDir()
	in := writeHandshakePcap(t, src)
	for _, args := range [][]string{
		{"-ttl", "0"},
		{"-ttl", "255"},
		{"-ttl", "-1"},
		{"-vlan-add", "0", "-vlan-pcp", "7"},
		{"-vlan-add", "4094"},
		{"-tcp-seq-shift", "4294967295"},
	} {
		out := filepath.Join(t.TempDir(), "out.pcap")
		if err := cmdRewrite(append([]string{"-in", in, "-o", out}, args...)); err != nil {
			t.Fatalf("rewrite %v: %v", args, err)
		}
	}
}

// writeNullPcap writes a one-packet DLT_NULL (BSD loopback) capture.
func writeNullPcap(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "loopback.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w, err := pcapio.NewWriter(f, wire.LinkNull, true)
	if err != nil {
		t.Fatal(err)
	}
	// Reuse the Ethernet builder and replace its 14-byte header with the
	// 4-byte host-order address family (AF_INET = 2).
	frame := ethTCP("127.0.0.1", "127.0.0.1", 5000, 80, 1, 0, wire.FlagSYN, nil)[14:]
	hdr := make([]byte, 4)
	binary.LittleEndian.PutUint32(hdr, 2)
	data := append(hdr, frame...)
	if err := w.Write(&pcapio.Record{Time: time.Unix(1700000000, 0).UTC(), Data: data}); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRewriteVLANEditsRejectNonEthernet(t *testing.T) {
	src := t.TempDir()
	in := writeNullPcap(t, src)
	for _, args := range [][]string{{"-vlan-add", "5"}, {"-vlan-del"}} {
		dir := t.TempDir()
		out := filepath.Join(dir, "out.pcap")
		err := cmdRewrite(append([]string{"-in", in, "-o", out}, args...))
		if err == nil {
			t.Fatalf("rewrite %v on a Null/Loopback capture succeeded; want an error", args)
		}
		if !strings.Contains(err.Error(), "Null/Loopback") {
			t.Fatalf("error %q does not name the link type", err)
		}
		assertNoOutput(t, dir, out)
	}
	// Non-VLAN edits on the same capture still work.
	out := filepath.Join(t.TempDir(), "out.pcap")
	if err := cmdRewrite([]string{"-in", in, "-o", out, "-ttl", "9"}); err != nil {
		t.Fatalf("ttl rewrite on Null/Loopback: %v", err)
	}
}
