package supportbundle

import (
	"archive/zip"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func bundleText(t *testing.T, report map[string]any) (string, error) {
	t.Helper()
	for key, value := range map[string]any{"tool": "livewire", "captureDigest": "sha256:capture", "plan": map[string]any{}} {
		if _, ok := report[key]; !ok {
			report[key] = value
		}
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "support.zip")
	if _, err := Create(Options{ReportData: data, OutputPath: out, Version: "test"}); err != nil {
		return "", err
	}
	zr, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var combined strings.Builder
	for _, file := range zr.File {
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
		combined.Write(b)
	}
	return combined.String(), nil
}

// An HTTP credential is the scheme and the value after it, and a Cookie header
// carries several values; redacting only the first token leaves the secret.
func TestBundleRedactsWholeCredentialHeaders(t *testing.T) {
	secrets := []string{"eyJhbGciOiJIUzI1NiJ9.payload.sig", "dXNlcjpodW50ZXIy", "s3ss10n", "cafef00d", "0123abcd", "d1g3st"}
	text, err := bundleText(t, map[string]any{
		"error": "request 2 failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig was rejected",
		"results": []any{
			map[string]any{"error": "Proxy-Authorization: Basic dXNlcjpodW50ZXIy"},
			map[string]any{"error": "sent Cookie: sid=s3ss10n; theme=dark; csrf=cafef00d\r\nHost: device"},
			map[string]any{"error": "got Set-Cookie: track=1; Path=/\nSet-Cookie: auth=0123abcd; HttpOnly"},
			map[string]any{"error": `authorization: Digest username="op", response="d1g3st"`},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Errorf("bundle still contains %q:\n%s", secret, text)
		}
	}
	if !strings.Contains(text, "Host: device") {
		t.Errorf("redaction ran past the end of the header line:\n%s", text)
	}
}

// The dashboard and CLI accept -set http.header.<Name>=value; a session cookie
// or API key supplied that way is a credential even though its name has none of
// the generic markers.
func TestBundleRedactsCookieAndAPIKeyFields(t *testing.T) {
	text, err := bundleText(t, map[string]any{
		"variables": map[string]any{"http.header.Cookie": "sid=s3ss10n", "http.header.X-API-Key": "k3yk3yk3y", "dns.name": "plc.example"},
		"note":      "retry with sid=s3ss10n and k3yk3yk3y",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"s3ss10n", "k3yk3yk3y"} {
		if strings.Contains(text, secret) {
			t.Errorf("bundle still contains %q:\n%s", secret, text)
		}
	}
	if !strings.Contains(text, "plc.example") {
		t.Errorf("non-secret variable was removed:\n%s", text)
	}
}

// outcome.tlsSecretsSource names where TLS secrets came from (none, embedded or
// external); its name matches the "secret" marker but its value is not one, and
// treating it as a secret erased that word from every string in the report.
func TestBundleKeepsTLSSecretsSourceButRedactsRealSecrets(t *testing.T) {
	text, err := bundleText(t, map[string]any{
		"outcome":     map[string]any{"tlsSecretsSource": "none", "token": "t0k3nv4lu3"},
		"variables":   map[string]any{"mqtt.password": "hunter2pw"},
		"limitations": []any{"TLS secrets: none supplied; connect to nonexistent host failed", "login hunter2pw used t0k3nv4lu3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"tlsSecretsSource": "none"`, "TLS secrets: none supplied", "nonexistent host"} {
		if !strings.Contains(text, want) {
			t.Errorf("bundle lost %q:\n%s", want, text)
		}
	}
	for _, secret := range []string{"hunter2pw", "t0k3nv4lu3"} {
		if strings.Contains(text, secret) {
			t.Errorf("bundle still contains %q:\n%s", secret, text)
		}
	}
	// An unexpected value in the same field is not a known enumeration and stays redacted.
	text, err = bundleText(t, map[string]any{
		"outcome": map[string]any{"tlsSecretsSource": "x-s3cr3t-v4lu3"},
		"note":    "saw x-s3cr3t-v4lu3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "s3cr3t") {
		t.Errorf("unexpected tlsSecretsSource value was not redacted:\n%s", text)
	}
}

func TestBundleRejectsEveryPrivateKeyAndKeyLogForm(t *testing.T) {
	random, secret := strings.Repeat("ab", 32), strings.Repeat("cd", 48)
	for name, material := range map[string]string{
		"rsa":       "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
		"ec":        "-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----",
		"encrypted": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF\n-----END ENCRYPTED PRIVATE KEY-----",
		"handshake": "CLIENT_HANDSHAKE_TRAFFIC_SECRET " + random + " " + secret,
		"server":    "SERVER_HANDSHAKE_TRAFFIC_SECRET " + random + " " + secret,
		"exporter":  "EXPORTER_SECRET " + random + " " + secret,
		"early":     "CLIENT_EARLY_TRAFFIC_SECRET " + random + " " + secret,
	} {
		t.Run(name, func(t *testing.T) {
			if text, err := bundleText(t, map[string]any{"note": material}); err == nil {
				t.Fatalf("bundle accepted key material:\n%s", text)
			}
		})
	}
}
