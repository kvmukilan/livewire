package runstate

import (
	"path/filepath"
	"strings"
	"testing"
)

// An event the store refuses must not reach the journal. A refused record that
// was already written and synced fails chain replay on every later open, so one
// rejected call made the whole run permanently unresumable.
func TestRejectedEventIsNotPersisted(t *testing.T) {
	manifest := Manifest{Version: Version, CaptureDigest: "capture", ConfigurationDigest: "config"}
	for name, reject := range map[string]func(*Store) error{
		"ack before begin":    func(s *Store) error { return s.Record("1/late", "ack", 1) },
		"intent before begin": func(s *Store) error { return s.Record("1/late", "intent", 0) },
		"unknown kind":        func(s *Store) error { return s.Record("1/tcp-0", "rewind", 0) },
		"negative operation":  func(s *Store) error { return s.Record("1/tcp-0", "ack", -1) },
		"empty session":       func(s *Store) error { return s.Record("", "ack", 1) },
		"oversized session":   func(s *Store) error { return s.Record(strings.Repeat("s", 257), "ack", 1) },
		"empty evidence":      func(s *Store) error { return s.EvidenceReference("", true) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "run")
			s, err := Open(dir, manifest, false, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Begin("1/tcp-0", false); err != nil {
				t.Fatal(err)
			}
			if err := s.Record("1/tcp-0", "ack", 3); err != nil {
				t.Fatal(err)
			}
			if err := reject(s); err == nil {
				t.Fatal("invalid event was accepted")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			resumed, err := Open(dir, manifest, true, false)
			if err != nil {
				t.Fatalf("run cannot be resumed after a rejected event: %v", err)
			}
			defer resumed.Close()
			if got := resumed.Progress()["1/tcp-0"]; !got.Started || got.LastConfirmed != 3 {
				t.Fatalf("confirmed progress was lost: %+v", got)
			}
		})
	}
}
