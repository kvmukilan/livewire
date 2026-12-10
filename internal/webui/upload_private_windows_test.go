package webui

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Mode 0600 keeps an uploaded SSH key or TLS key log private on Unix. Windows
// ignores those bits, so without an explicit ACL the file inherits whatever the
// working folder grants, which outside a profile directory is every local user.
func TestUploadedSecretsAreOwnerOnlyOnWindows(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(dir)
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"kind=key&name=id_ed25519.pem", "kind=keylog&name=session.keys"} {
		w := uploadRequest(s, query, "application/octet-stream", s.CSRFToken(), []byte("secret material"))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", query, w.Code, w.Body)
		}
	}
	for _, name := range []string{"id_ed25519.pem", "session.keys"} {
		sd, err := windows.GetNamedSecurityInfo(filepath.Join(dir, name), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		control, _, err := sd.Control()
		if err != nil {
			t.Fatal(err)
		}
		acl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if control&windows.SE_DACL_PROTECTED == 0 || acl == nil || acl.AceCount != 1 {
			t.Fatalf("%s is not protected and owner-only: %s", name, sd.String())
		}
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, 0, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid) {
			t.Fatalf("%s grants another principal: %s", name, sd.String())
		}
	}
	// The uploaded key must still be usable by the run handlers.
	path, err := s.existingArtifactPath("id_ed25519.pem", ".pem")
	if err != nil {
		t.Fatal(err)
	}
	if data, err := s.readRootedBytes(path, 1<<20); err != nil || string(data) != "secret material" {
		t.Fatalf("read back %q: %v", data, err)
	}
}
