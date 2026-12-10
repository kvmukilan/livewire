package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/kvmukilan/livewire/internal/adapters"
	"github.com/kvmukilan/livewire/internal/lab"
	"github.com/kvmukilan/livewire/internal/replay"
	"github.com/kvmukilan/livewire/internal/replayintent"
	"github.com/kvmukilan/livewire/internal/supportbundle"
)

type planReq struct {
	Shape     string            `json:"shape,omitempty"`
	Secure    secureInputs      `json:"secure,omitempty"`
	Mode      string            `json:"mode,omitempty"`
	Sessions  []string          `json:"sessions,omitempty"`
	Pcap      string            `json:"pcap"`
	Profile   string            `json:"profile"`
	RulePacks []json.RawMessage `json:"rulePacks,omitempty"`
	UDPIdleMS int               `json:"udpIdleMs,omitempty"`
}

func registryForRulePacks(packs []json.RawMessage) (*replay.Registry, error) {
	registry := adapters.DefaultRegistry()
	for i, raw := range packs {
		a, err := adapters.CompileRulePackJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("rulePacks[%d]: %w", i, err)
		}
		registry.Register(a)
	}
	return registry, nil
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("POST required"))
		return
	}
	var req planReq
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	path, err := s.pcapPath(req.Pcap)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	capture, digest, err := s.loadCaptureSnapshot(path)
	records := capture.Records
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	profile, err := replay.ParseProfile(req.Profile)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if req.UDPIdleMS < 0 {
		writeErr(w, 400, fmt.Errorf("udpIdleMs must not be negative"))
		return
	}
	if req.UDPIdleMS > int(time.Hour/time.Millisecond) {
		writeErr(w, 400, fmt.Errorf("udpIdleMs must not exceed 3600000"))
		return
	}
	registry, err := registryForRulePacks(req.RulePacks)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	keys, _, err := s.selectTLSKeys(req.Secure.Keylog, capture.TLSKeyLog())
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	inspection, err := replayintent.Inspect(records, replayintent.Options{KeyLog: keys, Mode: req.Mode, Profile: string(profile), Sessions: req.Sessions, UDPIdle: time.Duration(req.UDPIdleMS) * time.Millisecond}, registry)
	if req.Shape == "lab" {
		inspection, err = replayintent.InspectLab(records, replayintent.Options{Mode: req.Mode, Profile: req.Profile, Sessions: req.Sessions, UDPIdle: time.Duration(req.UDPIdleMS) * time.Millisecond})
	} else if req.Shape != "" && req.Shape != "one" {
		writeErr(w, 400, fmt.Errorf("shape must be one or lab"))
		return
	}
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	trace, plan := inspection.Trace, inspection.Plan
	writeJSON(w, map[string]any{
		"captureDigest": digest,
		"capture":       map[string]any{"packets": trace.Packets, "sessions": len(trace.Sessions), "rawFrames": len(trace.Raw)},
		"mode":          inspection.Mode, "readiness": inspection.Readiness, "selectedPackets": inspection.SelectedPackets, "excludedPackets": inspection.ExcludedPackets,
		"plan": plan, "limitations": plan.Limitations(), "adapters": registry.Names(), "adapterVersions": adapters.VersionsForRegistry(registry), "sessions": trace.Sessions,
	})
}

type validateReq struct {
	Pcap     string        `json:"pcap,omitempty"`
	Topology *lab.Topology `json:"topology,omitempty"`
	Scenario *lab.Scenario `json:"scenario,omitempty"`
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	var req validateReq
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if req.Topology == nil && req.Scenario == nil {
		writeErr(w, 400, fmt.Errorf("topology or scenario is required"))
		return
	}
	if req.Topology != nil {
		if err := req.Topology.Validate(); err != nil {
			writeErr(w, 400, err)
			return
		}
		if req.Pcap != "" {
			path, err := s.pcapPath(req.Pcap)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			records, _, err := s.loadPcap(path)
			if err != nil {
				writeErr(w, 400, err)
				return
			}
			if err := req.Topology.ValidateTrace(replay.ExtractTrace(records, replay.ExtractOptions{})); err != nil {
				writeErr(w, 400, err)
				return
			}
		}
	}
	if req.Scenario != nil {
		if err := req.Scenario.Validate(); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	writeJSON(w, map[string]any{"valid": true})
}

func (s *Server) handleArtifact(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" || filepath.Base(name) != name {
		writeErr(w, 400, fmt.Errorf("invalid artifact name"))
		return
	}
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".json") && !strings.HasSuffix(lower, ".pcap") && !strings.HasSuffix(lower, ".pcapng") && !strings.HasSuffix(lower, ".zip") {
		writeErr(w, 400, fmt.Errorf("unsupported artifact type"))
		return
	}
	f, err := s.root.Open(name)
	if err != nil {
		writeErr(w, 404, fmt.Errorf("artifact not found"))
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeErr(w, 404, fmt.Errorf("artifact not found"))
		return
	}
	// Never let net/http sniff the type. An artifact's bytes are chosen by
	// whoever supplied the capture, and a sniffed text/html response from this
	// origin could run script with access to the session's CSRF token.
	contentType := "application/octet-stream"
	switch {
	case strings.HasSuffix(lower, ".json"):
		contentType = "application/json"
	case strings.HasSuffix(lower, ".zip"):
		contentType = "application/zip"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

type bundleReq struct {
	Report   string   `json:"report"`
	Evidence []string `json:"evidence,omitempty"`
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("POST required"))
		return
	}
	var req bundleReq
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if filepath.Base(req.Report) != req.Report || !strings.HasSuffix(strings.ToLower(req.Report), ".json") {
		writeErr(w, 400, fmt.Errorf("report must be a JSON artifact name"))
		return
	}
	reportPath, err := s.existingArtifactPath(req.Report, ".json")
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	var evidence []supportbundle.EvidenceReference
	for _, name := range req.Evidence {
		lower := strings.ToLower(name)
		if filepath.Base(name) != name || !strings.HasSuffix(lower, ".pcap") && !strings.HasSuffix(lower, ".pcapng") {
			writeErr(w, 400, fmt.Errorf("invalid evidence artifact %q", name))
			return
		}
		path, err := s.existingArtifactPath(name, ".pcap", ".pcapng")
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		f, err := s.openRootedPath(path)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		ref, refErr := supportbundle.Reference(name, f)
		if err := errors.Join(refErr, f.Close()); err != nil {
			writeErr(w, 400, err)
			return
		}
		evidence = append(evidence, ref)
	}
	reportData, err := s.readRootedBytes(reportPath, 16<<20)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	base := strings.TrimSuffix(req.Report, filepath.Ext(req.Report))
	name := base + "." + time.Now().UTC().Format("20060102T150405.000000000Z") + ".support.zip"
	manifest, err := supportbundle.Create(supportbundle.Options{
		ReportData: reportData, Evidence: evidence, OutputPath: filepath.Join(s.dir, name), Version: s.version,
	})
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	s.mu.Lock()
	currentJob := s.job
	s.mu.Unlock()
	if currentJob != nil {
		currentJob.artifact(name)
	}
	writeJSON(w, map[string]any{"name": name, "manifest": manifest})
}

func (s *Server) existingArtifactPath(name string, suffixes ...string) (string, error) {
	if name == "" || filepath.Base(name) != name {
		return "", fmt.Errorf("invalid artifact name")
	}
	lower := strings.ToLower(name)
	allowed := false
	for _, suffix := range suffixes {
		allowed = allowed || strings.HasSuffix(lower, suffix)
	}
	if !allowed {
		return "", fmt.Errorf("unsupported artifact type")
	}
	f, err := s.root.Open(name)
	if err != nil {
		return "", err
	}
	info, err := f.Stat()
	if err = errors.Join(err, f.Close()); err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("artifact is not a regular file")
	}
	return filepath.Join(s.dir, name), nil
}
