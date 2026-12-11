package securefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteFileAtomicPublishesPrivateFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	target := filepath.Join(dir, "report.json")
	if err := WriteFileAtomic(target, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "secret" {
		t.Fatalf("data=%q err=%v", data, err)
	}
	if runtime.GOOS != "windows" {
		if mode := mustStat(t, target).Mode().Perm(); mode != 0o600 {
			t.Fatalf("file mode=%#o", mode)
		}
		if mode := mustStat(t, dir).Mode().Perm(); mode != 0o700 {
			t.Fatalf("directory mode=%#o", mode)
		}
	}
}

func TestWriteAtomicFailureLeavesNoArtifactOrTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "evidence.pcap")
	want := errors.New("short write")
	err := WriteAtomic(target, func(w io.Writer) error {
		if _, err := w.Write([]byte("partial")); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("error=%v", err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial target exists: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file leaked: %s", entry.Name())
		}
	}
}

func TestWriteFileAtomicNeverReplacesExistingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := WriteFileAtomic(target, []byte("replacement"))
	if err == nil {
		t.Fatal("existing target was replaced")
	}
	data, readErr := os.ReadFile(target)
	if readErr != nil || string(data) != "original" {
		t.Fatalf("existing target changed: data=%q err=%v", data, readErr)
	}
	entries, readDirErr := os.ReadDir(dir)
	if readDirErr != nil {
		t.Fatal(readDirErr)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file leaked after no-replace failure: %s", entry.Name())
		}
	}
}

func TestCreateRejectsExistingTargetBeforeCreatingTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(target); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Create existing target error = %v, want an exists error", err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".existing.json.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("Create left temporary files behind: %v", matches)
	}
}

func TestAbortAndInvalidCommitAreIdempotent(t *testing.T) {
	a, err := Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := a.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err == nil {
		t.Fatal("commit after abort succeeded")
	}
}

func TestCloseFailureDoesNotPublishArtifact(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "capture.pcap")
	a, err := Create(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	if err := a.File().Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err == nil {
		t.Fatal("commit unexpectedly ignored a closed output file")
	}
	if err := a.Abort(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial artifact was published: %v", err)
	}
}

// withoutHardLinks simulates a FAT or exFAT volume, where link creation fails.
// before, if set, runs inside the failing link call.
func withoutHardLinks(t *testing.T, before func(newname string)) {
	t.Helper()
	orig := linkFile
	t.Cleanup(func() { linkFile = orig })
	linkFile = func(oldname, newname string) error {
		if before != nil {
			before(newname)
		}
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: errors.New("hard links not supported")}
	}
}

func TestWriteFileAtomicPublishesWithoutHardLinks(t *testing.T) {
	withoutHardLinks(t, nil)
	dir := t.TempDir()
	target := filepath.Join(dir, "issue.pcap")
	if err := WriteFileAtomic(target, []byte("capture")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "capture" {
		t.Fatalf("data=%q err=%v", data, err)
	}
	assertNoTemporaryFiles(t, dir)
}

func TestCommitWithoutHardLinksNeverReplacesTargetCreatedAfterCreate(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	withoutHardLinks(t, func(newname string) {
		if err := os.WriteFile(newname, []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if err := WriteFileAtomic(target, []byte("replacement")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("error = %v, want an exists error", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "original" {
		t.Fatalf("existing target changed: data=%q err=%v", data, err)
	}
	assertNoTemporaryFiles(t, dir)
}

func TestRenameNoReplaceRefusesExistingTarget(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(src, dst); !errors.Is(err, os.ErrExist) {
		t.Fatalf("renameNoReplace error = %v, want an exists error", err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "original" {
		t.Fatalf("existing target changed: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("source lost after refused rename: %v", err)
	}
}

func assertNoTemporaryFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file leaked: %s", entry.Name())
		}
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
