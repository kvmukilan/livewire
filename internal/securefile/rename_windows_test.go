package securefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLongPathPrefixesOnlyLongPaths(t *testing.T) {
	long := strings.Repeat("a", 250)
	tests := []struct {
		in, want string
	}{
		{`C:\short\file`, `C:\short\file`},
		{`C:\` + long, `\\?\C:\` + long},
		{`C:/` + long + `/x`, `\\?\C:\` + long + `\x`},
		{`\\server\share\` + long, `\\?\UNC\server\share\` + long},
		{`\\?\C:\` + long, `\\?\C:\` + long},
		{`\\.\pipe\` + long, `\\.\pipe\` + long},
	}
	for _, tt := range tests {
		got, err := longPath(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("longPath(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}

	// A short relative path that is long once made absolute is prefixed too.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel := strings.Repeat("b", 250)
	got, err := longPath(rel)
	if want := `\\?\` + filepath.Join(cwd, rel); err != nil || got != want {
		t.Errorf("longPath(%q) = %q, %v; want %q", rel, got, err, want)
	}
}

func TestRenameNoReplaceHandlesLongPaths(t *testing.T) {
	dir := t.TempDir()
	deep := filepath.Join(dir, strings.Repeat("d", 120), strings.Repeat("e", 120))
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(deep, "src.tmp")
	dst := filepath.Join(deep, strings.Repeat("f", 60)+".pcap")
	if len(dst) < 300 {
		t.Fatalf("test path too short: %d", len(dst))
	}
	if err := os.WriteFile(src, []byte("capture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(src, dst); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "capture" {
		t.Fatalf("data=%q err=%v", data, err)
	}
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatalf("source still present: %v", err)
	}
}
