package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hardeningServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := NewServerWithConfig(Config{Dir: dir, ListenAddr: "127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	return s, s.Handler(), dir
}

func hardeningRequest(h http.Handler, method, target string, body string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://127.0.0.1:8080"+target, strings.NewReader(body))
	for name, value := range header {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The page embeds the session's CSRF token, and status and report responses
// carry target addresses and run details. None of it may be written to the
// browser's disk cache or served from it after the dashboard has stopped.
func TestDashboardResponsesAreNotCached(t *testing.T) {
	_, h, dir := hardeningServer(t)
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(`{"tool":"livewire"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/", "/api/status", "/api/pcaps", "/api/artifact?name=run.json", "/api/artifact?name=missing.json", "/nowhere"} {
		w := hardeningRequest(h, http.MethodGet, target, "", nil)
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s: Cache-Control=%q, want no-store (status %d)", target, got, w.Code)
		}
	}
}

// A capture is whatever bytes the uploader chose. Letting net/http sniff the
// type turns an HTML file named x.pcap into a text/html response from the
// dashboard's own origin, whose script could read the CSRF token.
func TestArtifactContentTypeIsNeverSniffed(t *testing.T) {
	s, h, dir := hardeningServer(t)
	page := "<!DOCTYPE html><html><script>alert(document.domain)</script></html>"
	w := hardeningRequest(h, http.MethodPost, "/api/upload?kind=capture&name=page.pcap", page, map[string]string{"Content-Type": "application/octet-stream", "X-Livewire-CSRF": s.CSRFToken()})
	if w.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", w.Code, w.Body.String())
	}
	for name, content := range map[string]string{"page.pcapng": page, "page.zip": page, "page.json": page} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{
		"page.pcap": "application/octet-stream", "page.pcapng": "application/octet-stream",
		"page.zip": "application/zip", "page.json": "application/json",
	} {
		w := hardeningRequest(h, http.MethodGet, "/api/artifact?name="+name, "", nil)
		if w.Code != http.StatusOK || w.Body.String() != page {
			t.Fatalf("%s: status=%d body=%q", name, w.Code, w.Body.String())
		}
		if got := w.Header().Get("Content-Type"); got != want {
			t.Errorf("%s: Content-Type=%q, want %q", name, got, want)
		}
		if got := w.Header().Get("Content-Disposition"); !strings.HasPrefix(got, "attachment") {
			t.Errorf("%s: Content-Disposition=%q", name, got)
		}
	}
}

// A request that is still in flight, or arrives, while the dashboard shuts
// down must get an error response, not crash its handler.
func TestRequestsAfterShutdownFailCleanly(t *testing.T) {
	s, h, dir := hardeningServer(t)
	if err := os.WriteFile(filepath.Join(dir, "run.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	post := map[string]string{"Content-Type": "application/json", "X-Livewire-CSRF": s.CSRFToken()}
	for _, request := range []struct{ method, target, body string }{
		{http.MethodGet, "/api/pcaps", ""},
		{http.MethodGet, "/api/artifact?name=run.json", ""},
		{http.MethodPost, "/api/bundle", `{"report":"run.json"}`},
		{http.MethodPost, "/api/capture", `{"iface":"lo","out":"new.pcap"}`},
		{http.MethodPost, "/api/run", `{"pcap":"a.pcap","profile":"functional","secure":{"keylog":"keys.log"}}`},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s %s panicked after shutdown: %v", request.method, request.target, r)
				}
			}()
			w := hardeningRequest(h, request.method, request.target, request.body, post)
			if w.Code < 400 {
				t.Errorf("%s %s: status=%d after shutdown", request.method, request.target, w.Code)
			}
		}()
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("upload panicked after shutdown: %v", r)
			}
		}()
		w := hardeningRequest(h, http.MethodPost, "/api/upload?kind=capture&name=late.pcap", "data", map[string]string{"Content-Type": "application/octet-stream", "X-Livewire-CSRF": s.CSRFToken()})
		if w.Code < 400 {
			t.Errorf("upload status=%d after shutdown", w.Code)
		}
	}()
}

// Control characters are already refused. The C1 range and the bidirectional
// overrides do the same damage in a file listing or a report: U+202E makes
// "evil<U+202E>gnpacp.exe"-style names read as something else.
func TestUploadRejectsInvisibleAndReorderingCharacters(t *testing.T) {
	s, h, dir := hardeningServer(t)
	for _, name := range []string{"a\u202eb.pcap", "a\u2066b.pcap", "a\u200fb.pcap", "a\u0085b.pcap", "a\u009bb.pcap", "a\u2028b.pcap", "a\xffb.pcap"} {
		w := hardeningRequest(h, http.MethodPost, "/api/upload?kind=capture&name="+url.QueryEscape(name), "data", map[string]string{"Content-Type": "application/octet-stream", "X-Livewire-CSRF": s.CSRFToken()})
		if w.Code != http.StatusBadRequest {
			t.Errorf("name %q: status=%d body=%s", name, w.Code, w.Body.String())
		}
	}
	w := hardeningRequest(h, http.MethodPost, "/api/upload?kind=capture&name="+url.QueryEscape("Prüfstand ①.pcap"), "data", map[string]string{"Content-Type": "application/octet-stream", "X-Livewire-CSRF": s.CSRFToken()})
	if w.Code != http.StatusOK {
		t.Errorf("ordinary non-ASCII name refused: status=%d body=%s", w.Code, w.Body.String())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("working folder holds %d entries, want only the accepted upload", len(entries))
	}
}
