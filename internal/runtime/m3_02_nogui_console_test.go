// m3-02_nogui_console_test.go verifies the M3-02 delivery path that the earlier
// acceptance round could only prove with a temporary HTTP server: the real
// runtime mounted from the production web bundle must serve the admin console
// over Admin HTTPS. It never weakens TLS verification; the pin check below is
// mandatory and a mismatch is a hard failure.
package runtime

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/web"
)

// TestEmbeddedConsoleServedOverAdminHTTPS proves the embedded console bundle is
// reachable through the real Admin HTTPS listener with the published SPKI pin,
// not only through a test-local file server.
func TestEmbeddedConsoleServedOverAdminHTTPS(t *testing.T) {
	if testing.Short() {
		t.Skip("network-backed assertion; skipped under -short")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	// Use the production asset bundle instead of the test-only fstest fixture.
	cfg.Assets = web.Assets
	service, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := service.Shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	}()
	if err := service.Start(ctx); err != nil {
		t.Fatal(err)
	}
	adminURL := service.AdminURL()
	if !strings.HasPrefix(adminURL, "https://") {
		t.Fatalf("Admin URL must be HTTPS, got %q", adminURL)
	}
	pin := strings.TrimPrefix(service.SPKIFingerprint(), "sha256:")
	if _, err := hex.DecodeString(pin); err != nil {
		t.Fatalf("invalid SPKI pin %q: %v", pin, err)
	}
	// The Admin certificate is self-signed by design, so chain verification to a
	// public CA cannot apply. InsecureSkipVerify only disables that PKI chain
	// check; VerifyConnection below still enforces the exact published SPKI pin,
	// TLS 1.3 and certificate validity, so a mismatch remains a hard failure.
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return io.ErrUnexpectedEOF
				}
				leaf := state.PeerCertificates[0]
				now := time.Now()
				if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
					return io.ErrUnexpectedEOF
				}
				sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
				if hex.EncodeToString(sum[:]) != pin {
					t.Errorf("served SPKI %s does not match published pin %s", hex.EncodeToString(sum[:]), pin)
					return io.ErrUnexpectedEOF
				}
				return nil
			},
		}},
	}
	defer client.CloseIdleConnections()

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := client.Get(adminURL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return resp.StatusCode, string(body)
	}

	status, _ := get("/api/v1/auth/csrf")
	if status != http.StatusNoContent {
		t.Fatalf("csrf status = %d, want 204", status)
	}
	status, document := get("/")
	if status != http.StatusOK {
		t.Fatalf("console status = %d, want 200", status)
	}
	for _, want := range []string{"虎符", "管理控制台"} {
		if !strings.Contains(document, want) {
			t.Fatalf("console document missing %q", want)
		}
	}
	status, stylesheet := get("/assets/app.css")
	if status != http.StatusOK || len(stylesheet) < 1000 {
		t.Fatalf("app.css status=%d bytes=%d", status, len(stylesheet))
	}
	if !strings.Contains(stylesheet, "--") {
		t.Fatal("app.css does not look like the design-token stylesheet")
	}
	modules := 0
	for _, name := range []string{"app.js", "api.js", "layout.js"} {
		status, body := get("/assets/" + name)
		if status != http.StatusOK || len(body) == 0 {
			t.Fatalf("%s status=%d bytes=%d", name, status, len(body))
		}
		modules++
	}
	t.Logf("EVIDENCE: real Admin HTTPS %s served embedded console (title + app.css + %d script modules) behind SPKI pin sha256:%s", adminURL, modules, pin)
}
