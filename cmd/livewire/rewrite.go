package main

import (
	"errors"
	"flag"
	"fmt"
	"math"

	"github.com/kvmukilan/livewire/internal/edit"
	"github.com/kvmukilan/livewire/internal/orchestration"
	"github.com/kvmukilan/livewire/internal/pcapio"
	"github.com/kvmukilan/livewire/internal/wire"
)

func cmdRewrite(args []string) (retErr error) {
	fs := flag.NewFlagSet("rewrite", flag.ContinueOnError)
	var inPath string
	fs.StringVar(&inPath, flagIn, "", "input pcap/pcapng file")
	var outPath string
	fs.StringVar(&outPath, flagOut, "", "output classic pcap file")
	fs.StringVar(&outPath, "out", "", "alias for -o")
	srcMAC := fs.String("srcmac", "", "rewrite source MAC (aa:bb:cc:dd:ee:ff)")
	dstMAC := fs.String("dstmac", "", "rewrite destination MAC")
	var pnat, srcMap, dstMap, portMap stringSlice
	fs.Var(&pnat, "pnat", "pseudo-NAT both endpoints: MATCH_CIDR,REWRITE_CIDR (repeatable)")
	fs.Var(&srcMap, "srcipmap", "pseudo-NAT source only: MATCH_CIDR,REWRITE_CIDR (repeatable)")
	fs.Var(&dstMap, "dstipmap", "pseudo-NAT destination only: MATCH_CIDR,REWRITE_CIDR (repeatable)")
	fs.Var(&portMap, "portmap", "remap TCP/UDP port FROM:TO (repeatable)")
	ttl := fs.Int("ttl", -1, "set IPv4 TTL / IPv6 hop limit (-1 = leave unchanged)")
	seqShift := fs.Uint("tcp-seq-shift", 0, "add a uniform offset to every TCP seq and ack")
	vlanAdd := fs.Int("vlan-add", -1, "push an 802.1Q VLAN tag with this VID (-1 = none)")
	vlanPCP := fs.Int("vlan-pcp", 0, "PCP for -vlan-add")
	vlanDel := fs.Bool("vlan-del", false, "strip all VLAN tags")
	fixcsum := fs.Bool("fixcsum", false, "recompute all checksums even when no field changed")
	allFlags := registerAllFlags(fs)
	fs.Usage = func() {
		fmt.Println("usage: livewire rewrite -in <in> -o <out> [edit options]")
		fmt.Println("\nApply static edits to a capture without replaying it.")
		printFlags(fs, flagIn, flagOut, "srcmac", "dstmac", "pnat", "portmap", "ttl", "fixcsum")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if handleAllFlags(fs, *allFlags, aliasSet{"out": true}) {
		return errAllFlags
	}
	if inPath == "" || outPath == "" {
		fs.Usage()
		return fmt.Errorf("-in and -o are required")
	}
	// Reject out-of-range values here: the conversions below would otherwise
	// truncate them silently (e.g. -ttl 256 writing TTL 0).
	if *ttl < -1 || *ttl > 255 {
		return fmt.Errorf("-ttl must be between 0 and 255 (or -1 to leave unchanged)")
	}
	if *seqShift > math.MaxUint32 {
		return fmt.Errorf("-tcp-seq-shift must be between 0 and %d", uint32(math.MaxUint32))
	}
	if *vlanAdd < -1 || *vlanAdd > 4094 {
		return fmt.Errorf("-vlan-add must be between 0 and 4094 (or -1 for none)")
	}
	if *vlanPCP < 0 || *vlanPCP > 7 {
		return fmt.Errorf("-vlan-pcp must be between 0 and 7")
	}

	rules := &edit.Rules{PortMap: map[uint16]uint16{}}
	if *srcMAC != "" {
		m, err := parseMAC(*srcMAC)
		if err != nil {
			return err
		}
		rules.SrcMAC = &m
	}
	if *dstMAC != "" {
		m, err := parseMAC(*dstMAC)
		if err != nil {
			return err
		}
		rules.DstMAC = &m
	}
	for _, s := range pnat {
		m, err := parseIPMap(s)
		if err != nil {
			return err
		}
		rules.SrcIPMap = append(rules.SrcIPMap, m)
		rules.DstIPMap = append(rules.DstIPMap, m)
	}
	for _, s := range srcMap {
		m, err := parseIPMap(s)
		if err != nil {
			return err
		}
		rules.SrcIPMap = append(rules.SrcIPMap, m)
	}
	for _, s := range dstMap {
		m, err := parseIPMap(s)
		if err != nil {
			return err
		}
		rules.DstIPMap = append(rules.DstIPMap, m)
	}
	for _, s := range portMap {
		f, t, err := parsePortMap(s)
		if err != nil {
			return err
		}
		rules.PortMap[f] = t
	}
	if *ttl >= 0 {
		v := uint8(*ttl)
		rules.TTL = &v
	}
	rules.SeqShift = uint32(*seqShift)
	if *vlanDel {
		rules.StripVLAN = true
	}
	if *vlanAdd >= 0 {
		rules.PushVLAN = &edit.VLANTag{VID: uint16(*vlanAdd), PCP: uint8(*vlanPCP)}
	}

	in, err := openInput(inPath)
	if err != nil {
		return err
	}
	af, err := orchestration.CreateArtifact(outPath)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, af.Abort()) }()

	var w *pcapio.Writer
	var link wire.LinkType
	edited := 0
	total := 0
	err = in.eachRecord(func(rec *pcapio.Record) error {
		total++
		// VLAN tags only exist in Ethernet frames; pushing or stripping one
		// on any other link type would corrupt the link header.
		if (rules.StripVLAN || rules.PushVLAN != nil) && rec.LinkType != wire.LinkEthernet {
			return fmt.Errorf("-vlan-add and -vlan-del need an Ethernet capture; packet %d has link type %s", total, linkName(rec.LinkType))
		}
		if w == nil {
			link = rec.LinkType
			w, err = pcapio.NewWriter(af, link, in.nanos)
			if err != nil {
				return err
			}
		}
		origCap := len(rec.Data)
		buf := rules.PreTransform(rec.Data)
		p, perr := wire.Parse(buf, rec.LinkType)
		if perr == nil {
			if rules.Apply(p) {
				edited++
			} else if *fixcsum {
				p.RecalcChecksums()
			}
		}
		// Account for length change from VLAN edits.
		delta := len(buf) - origCap
		rec.Data = buf
		rec.CapLen = len(buf)
		rec.OrigLen += delta
		return w.Write(rec)
	})
	if err != nil {
		return err
	}
	if w != nil {
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if err := af.Commit(); err != nil {
		return err
	}
	fmt.Printf("rewrote %d/%d packets -> %s (link %s)\n", edited, total, outPath, linkName(link))
	return nil
}
