package runstate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func testManifest() Manifest {
	return Manifest{Version: Version, CaptureDigest: "capture", ConfigurationDigest: "config"}
}
func TestCrashResumeDoesNotRepeatUncertainWrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, e := Open(dir, testManifest(), false, false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Begin("1/tcp-0", false); e != nil {
		t.Fatal(e)
	}
	if e = s.Record("1/tcp-0", "intent", 1); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = Open(dir, testManifest(), true, false)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = s.Begin("1/tcp-0", false); e == nil || !strings.Contains(e.Error(), "uncertain") {
		t.Fatalf("unsafe resume: %v", e)
	}
	if _, e = s.Begin("1/tcp-0", true); e != nil {
		t.Fatal(e)
	}
	if e = s.Record("1/tcp-0", "ack", 1); e != nil {
		t.Fatal(e)
	}
	if e = s.Finish("1/tcp-0", Result{Completed: true, Verified: true, Matched: true, Sent: 1, Received: 1}); e != nil {
		t.Fatal(e)
	}
	r, e := s.Begin("1/tcp-0", false)
	if e != nil || r == nil || !r.Matched {
		t.Fatalf("lost completion %v %v", r, e)
	}
}
func TestJournalLockAndIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, e := Open(dir, testManifest(), false, false)
	if e != nil {
		t.Fatal(e)
	}
	if other, e := Open(dir, testManifest(), true, false); e == nil {
		other.Close()
		t.Fatal("concurrent writer accepted")
	}
	s.Close()
	m := testManifest()
	m.ConfigurationDigest = "changed"
	if other, e := Open(dir, m, true, false); e == nil {
		other.Close()
		t.Fatal("changed configuration accepted")
	}
}
func TestJournalTailRecoveryAndCommittedCorruption(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial-tail", true: "committed-corruption"}[corrupt], func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "run")
			s, e := Open(dir, testManifest(), false, false)
			if e != nil {
				t.Fatal(e)
			}
			s.Begin("1/tcp", false)
			s.Close()
			path := filepath.Join(dir, "journal.jsonl")
			b, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if corrupt {
				b = bytes.Replace(b, []byte("begin"), []byte("bogus"), 1)
			} else {
				b = append(b, []byte(`{"sequence":2`)...)
			}
			if e = os.WriteFile(path, b, 0600); e != nil {
				t.Fatal(e)
			}
			s, e = Open(dir, testManifest(), true, false)
			if corrupt {
				if e == nil {
					s.Close()
					t.Fatal("corruption accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = s.Record("1/tcp", "intent", 1); e != nil {
				t.Fatal(e)
			}
			s.Close()
			s, e = Open(dir, testManifest(), true, false)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			if !s.Progress()["1/tcp"].Uncertain {
				t.Fatal("lost tail replacement")
			}
		})
	}
}
func TestPreviewDoesNotMutateAndFailedWritesStop(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, e := Open(dir, testManifest(), false, false)
	if e != nil {
		t.Fatal(e)
	}
	s.Begin("1/tcp", false)
	s.Close()
	path := filepath.Join(dir, "journal.jsonl")
	before, _ := os.ReadFile(path)
	s, e = Open(dir, testManifest(), true, true)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Record("1/tcp", "intent", 1); e == nil {
		t.Fatal("preview wrote journal")
	}
	s.Close()
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("preview mutated progress")
	}
	s, e = Open(dir, testManifest(), true, false)
	if e != nil {
		t.Fatal(e)
	}
	s.journal.Close()
	if e = s.Record("1/tcp", "intent", 1); e == nil {
		t.Fatal("failed write ignored")
	}
	if _, e = s.Begin("1/other", true); e == nil {
		t.Fatal("continued after persistence failure")
	}
	s.Close()
}

func TestCloseDiscardingUnusedKeepsJournaledAndResumedState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, e := Open(dir, testManifest(), false, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CloseDiscardingUnused(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(dir); !os.IsNotExist(e) {
		t.Fatalf("unused new state directory was kept: %v", e)
	}
	if s, e = Open(dir, testManifest(), false, false); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Begin("1/tcp-0", false); e != nil {
		t.Fatal(e)
	}
	if e = s.CloseDiscardingUnused(); e != nil {
		t.Fatal(e)
	}
	if s, e = Open(dir, testManifest(), true, false); e != nil {
		t.Fatalf("journaled state was discarded: %v", e)
	}
	if e = s.CloseDiscardingUnused(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dir, "journal.jsonl")); e != nil {
		t.Fatalf("resumed state was discarded: %v", e)
	}
}

func TestResumedStateWithoutEventsIsKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, e := Open(dir, testManifest(), false, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	if s, e = Open(dir, testManifest(), true, false); e != nil {
		t.Fatal(e)
	}
	if e = s.CloseDiscardingUnused(); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"journal.jsonl", "manifest.json", "run.lock"} {
		if _, e = os.Stat(filepath.Join(dir, name)); e != nil {
			t.Fatalf("resumed state with no events lost %s: %v", name, e)
		}
	}
}

func TestDiscardLeavesADirectoryWithOtherFilesIntact(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	s, e := Open(dir, testManifest(), false, false)
	if e != nil {
		t.Fatal(e)
	}
	extra := filepath.Join(dir, "notes.txt")
	if e = os.WriteFile(extra, []byte("x"), 0o600); e != nil {
		t.Fatal(e)
	}
	if e = s.CloseDiscardingUnused(); e != nil {
		t.Fatalf("an intact directory should close without error: %v", e)
	}
	for _, name := range []string{"notes.txt", "journal.jsonl", "manifest.json", "run.lock"} {
		if _, e = os.Stat(filepath.Join(dir, name)); e != nil {
			t.Fatalf("partial delete removed %s: %v", name, e)
		}
	}
}

func TestDiscardDoesNotFollowASwappedPath(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "run")
	s, e := Open(dir, testManifest(), false, false)
	if e != nil {
		t.Fatal(e)
	}
	moved := filepath.Join(base, "moved")
	other := filepath.Join(base, "other")
	if e = os.Mkdir(other, 0o700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"journal.jsonl", "manifest.json", "run.lock"} {
		if e = os.WriteFile(filepath.Join(other, name), []byte("keep"), 0o600); e != nil {
			t.Fatal(e)
		}
	}
	// Windows cannot rename a directory with open files in it.
	if runtime.GOOS == "windows" {
		s.Close()
	}
	if e = os.Rename(dir, moved); e != nil {
		t.Fatal(e)
	}
	for _, swap := range []func() error{
		func() error { return os.Symlink(other, dir) },
		func() error { return os.Rename(other, dir) },
	} {
		if e = swap(); e != nil {
			if os.IsPermission(e) || errors.Is(e, syscall.Errno(1314)) { // ERROR_PRIVILEGE_NOT_HELD
				continue
			}
			t.Fatal(e)
		}
		if e = s.CloseDiscardingUnused(); e != nil {
			t.Fatal(e)
		}
		for _, name := range []string{"journal.jsonl", "manifest.json", "run.lock"} {
			if _, e = os.Stat(filepath.Join(dir, name)); e != nil {
				t.Fatalf("discard followed a swapped path and removed %s: %v", name, e)
			}
		}
		return
	}
	t.Skip("cannot swap the state path on this system")
}
