package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kvmukilan/livewire/internal/pcapio"
)

func joined(lines []string) string { return strings.Join(lines, "\n") }

func TestMissingFileHintNamesTheFolderAndTheLikelyFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "issue.pcapng"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, typed := range []string{"issue.pcap", "isue.pcapng", "Issue.PCAPNG.bak"} {
		_, err := os.Open(filepath.Join(dir, typed))
		got := joined(errorHints("check", []string{typed}, err))
		if !strings.Contains(got, dir) || !strings.Contains(got, "Check the spelling") {
			t.Errorf("%s: hint should say where it looked and what to do:\n%s", typed, got)
		}
		wantSuggestion := typed != "Issue.PCAPNG.bak"
		if strings.Contains(got, "Did you mean \""+filepath.Join(dir, "issue.pcapng")+"\"?") != wantSuggestion {
			t.Errorf("%s: suggestion present = %v, want %v:\n%s", typed, !wantSuggestion, wantSuggestion, got)
		}
	}
}

func TestClosestFilePrefersTheSameNameInAnotherCase(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"issue.PCAP", "issue.txt", "other.pcap"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := closestFile("issue.pcap", entries); got != "issue.PCAP" {
		t.Errorf("closestFile = %q, want the wrong-case match issue.PCAP", got)
	}
	if got := closestFile("unrelated-name.bin", entries); got != "" {
		t.Errorf("closestFile suggested %q for an unrelated name", got)
	}
}

func TestMissingFolderHint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodir", "issue.pcap")
	_, err := os.Open(path)
	got := joined(errorHints("check", []string{path}, err))
	if !strings.Contains(got, "nodir") || !strings.Contains(got, "does not exist") {
		t.Errorf("hint should name the missing folder:\n%s", got)
	}
}

func TestDirectoryHintPointsAtACaptureInside(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.pcap"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got := joined(directoryHints(dir))
	if !strings.Contains(got, "is a folder, not a capture file") || !strings.Contains(got, filepath.Join(dir, "a.pcap")) {
		t.Errorf("directory hint should offer a capture inside the folder:\n%s", got)
	}
	if got := joined(directoryHints(t.TempDir())); !strings.Contains(got, ".pcap or .pcapng") {
		t.Errorf("empty-folder hint should say what kind of file is expected:\n%s", got)
	}
}

func TestCaptureFormatHints(t *testing.T) {
	if got := joined(errorHints("check", nil, fmt.Errorf("load: %w", pcapio.ErrBadMagic))); !strings.Contains(got, "not a PCAP or PCAPNG capture") {
		t.Errorf("bad-magic hint missing:\n%s", got)
	}
	if got := joined(errorHints("check", nil, pcapio.ErrTruncated)); !strings.Contains(got, "incomplete") {
		t.Errorf("truncated hint missing:\n%s", got)
	}
	empty := filepath.Join(t.TempDir(), "empty.pcap")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := joined(errorHints("check", []string{"-details", empty}, io.EOF)); !strings.Contains(got, "is empty (0 bytes)") {
		t.Errorf("empty-file hint missing:\n%s", got)
	}
	// EOF from a network read must not be explained as an empty capture.
	if got := errorHints("live", []string{"-t", "127.0.0.1"}, io.EOF); len(got) != 0 {
		t.Errorf("EOF without an empty file argument should have no hint: %v", got)
	}
	if got := errorHints("live", nil, errors.New("device closed the connection")); len(got) != 0 {
		t.Errorf("an unrelated error should have no hint: %v", got)
	}
}

func TestUnknownFlagHintSuggestsTheClosestOption(t *testing.T) {
	fs := flag.NewFlagSet("live", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("dry-run", false, "")
	fs.String("t", "", "")
	registerAllFlags(fs)
	if lastFlagSet != fs {
		t.Fatal("registerAllFlags should record the running command's flag set")
	}
	err := fs.Parse([]string{"-dryrun"})
	got := joined(errorHints("live", nil, err))
	if !strings.Contains(got, "Did you mean -dry-run?") || !strings.Contains(got, "livewire live -all-flags") {
		t.Errorf("unknown-flag hint should suggest -dry-run and point at -all-flags:\n%s", got)
	}
	err = fs.Parse([]string{"-zzzzzzzz"})
	got = joined(errorHints("live", nil, err))
	if strings.Contains(got, "Did you mean") || !strings.Contains(got, "-all-flags") {
		t.Errorf("a flag unlike any option should only point at -all-flags:\n%s", got)
	}
}

func TestVersionSpellings(t *testing.T) {
	for _, name := range []string{"--version", "-version", "-V"} {
		if !isVersionRequest(name) {
			t.Errorf("%s should print the version", name)
		}
	}
	for _, name := range []string{"version", "-v", "live", ""} {
		if isVersionRequest(name) {
			t.Errorf("%s must not be treated as a version flag", name)
		}
	}
}

func TestDeviceIPErrorSaysWhatToType(t *testing.T) {
	_, err := chooseDeviceIP("not a host")
	if err == nil || !strings.Contains(err.Error(), `-t "not a host" is not an IP address`) || !strings.Contains(err.Error(), "-t 192.168.1.50") {
		t.Errorf("unhelpful -t error: %v", err)
	}
	if ip, err := chooseDeviceIP("192.168.1.50:502"); err != nil || ip.String() != "192.168.1.50" {
		t.Errorf("an ip:port paste should still be accepted: %v %v", ip, err)
	}
}

// TestBinaryMistakesGetANextStep runs the real binary through the mistakes a
// first-time operator makes and checks each one ends with something to do.
func TestBinaryMistakesGetANextStep(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	pcap := writeHandshakePcap(t, dir)
	notCapture := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notCapture, []byte("this is not a capture file at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	exitCode := func(err error) int {
		var exit interface{ ExitCode() int }
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		return 0
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want []string
	}{
		{"missing capture", []string{"check", pcap + "x"}, 1, []string{"Hint: there is no", "Did you mean \"" + pcap + "\"?"}},
		{"not a capture", []string{"check", notCapture}, 1, []string{"not a PCAP or PCAPNG capture"}},
		{"folder", []string{"check", dir}, 1, []string{"is a folder, not a capture file"}},
		{"mistyped flag", []string{"reproduce", pcap, "-dryrun"}, 1, []string{"Did you mean -dry-run?", "livewire reproduce -all-flags"}},
		{"no connection", []string{"reproduce", pcap}, 1, []string{"livewire ifaces", "-dry-run"}},
		{"bad target", []string{"live", pcap, "-t", "device one", "-dry-run"}, 1, []string{"is not an IP address", "-t 192.168.1.50"}},
		{"mistyped command", []string{"reprodce", pcap}, 2, []string{"Did you mean 'livewire reproduce'?"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, err := runBinaryStreams(t, bin, tc.args...)
			if got := exitCode(err); got != tc.code {
				t.Errorf("exit code = %d, want %d\n%s", got, tc.code, stderr)
			}
			for _, want := range tc.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr is missing %q:\n%s", want, stderr)
				}
			}
		})
	}
	for _, flagName := range []string{"--version", "-version", "-V"} {
		stdout, _, err := runBinaryStreams(t, bin, flagName)
		if err != nil || strings.TrimSpace(stdout) != "livewire "+version {
			t.Errorf("%s should print the version and exit 0: %v %q", flagName, err, stdout)
		}
	}
}

func TestExistingStateDirHintIsNotACaptureHint(t *testing.T) {
	state := t.TempDir()
	err := os.Mkdir(state, 0o700)
	for _, args := range [][]string{
		{"issue.pcap", "-t", "127.0.0.1", "-state-dir", state},
		{"issue.pcap", "--state-dir=" + state},
	} {
		got := joined(errorHints("live", args, err))
		if strings.Contains(got, "not a capture file") || !strings.Contains(got, "-resume "+state) || !strings.Contains(got, "new directory") {
			t.Errorf("%v: existing -state-dir should point at -resume or a new directory:\n%s", args, got)
		}
	}
	file := filepath.Join(t.TempDir(), "run1")
	if e := os.WriteFile(file, nil, 0o600); e != nil {
		t.Fatal(e)
	}
	fileErr := os.Mkdir(file, 0o700)
	if got := joined(errorHints("live", []string{"issue.pcap", "-state-dir", file}, fileErr)); strings.Contains(got, "state directory") || strings.Contains(got, "-resume") || !strings.Contains(got, "is not a folder") {
		t.Errorf("an existing file given as -state-dir got a state-directory hint:\n%s", got)
	}
	// The capture itself given as a folder keeps the capture hint.
	_, err = os.ReadFile(state)
	if got := joined(errorHints("live", []string{state, "-t", "127.0.0.1"}, err)); !strings.Contains(got, "not a capture file") {
		t.Errorf("a folder given as the capture lost its hint:\n%s", got)
	}
}
