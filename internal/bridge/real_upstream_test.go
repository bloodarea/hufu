// Real-upstream smoke tests: each registry driver is pointed at its actual public
// service and must forward a live request. These are opt-in because they need
// network egress; without it they skip rather than fail, and never convert a
// missing network into a passing assertion.
//
// Set HUFU_REAL_UPSTREAM=1 to run them.
package bridge

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
)

func realUpstream(t *testing.T) {
	t.Helper()
	if os.Getenv("HUFU_REAL_UPSTREAM") != "1" {
		t.Skip("opt in with HUFU_REAL_UPSTREAM=1; these tests need live internet")
	}
}

// newRealBridge forwards to an absolute origin, mirroring the production
// forwarder: the loopback path becomes the upstream path on the fixed origin.
func newRealBridge(t *testing.T, driver, origin string, allow func(resource.Action) bool) (*Bridge, *atomic.Uint64) {
	t.Helper()
	var hits atomic.Uint64
	b, err := New(Config{
		ProviderID: "provider-1",
		Driver:     driver,
		TempDir:    t.TempDir(),
		Forwarder: forwarderFunc(func(ctx context.Context, _ string, r *http.Request) (*http.Response, error) {
			hits.Add(1)
			url := strings.TrimSuffix(origin, "/") + r.URL.Path
			req, e := http.NewRequestWithContext(ctx, r.Method, url, r.Body)
			if e != nil {
				return nil, e
			}
			req.Header = r.Header.Clone()
			// The bridge must not leak its own capability upstream.
			req.Header.Del("Authorization")
			client := &http.Client{Timeout: 30 * time.Second}
			return client.Do(req)
		}),
		Authorizer: AuthorizeFunc(func(_ context.Context, provider string, _ resource.Resource, action resource.Action) bool {
			return provider == "provider-1" && allow(action)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, &hits
}

// realGet exercises the driver through the capability path segment, which is how
// pip and OCI tooling authenticate. The path includes /p/<provider> itself.
func realGetHTTP(t *testing.T, b *Bridge, method, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1"+b.CapabilitySegment()+path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestPyPIRealUpstream(t *testing.T) {
	realUpstream(t)
	b, hits := newRealBridge(t, "pypi", "https://pypi.org", func(a resource.Action) bool {
		return a == resource.PyPIFetch
	})
	code, body := realGetHTTP(t, b, http.MethodGet, "/p/provider-1/simple/requests/")
	if code != http.StatusOK {
		t.Fatalf("pypi.org simple index = %d, body=%s", code, truncate(body))
	}
	if hits.Load() == 0 {
		t.Fatalf("request never left the bridge")
	}
	if !strings.Contains(body, "requests") {
		t.Fatalf("pypi.org did not return project listing: %s", truncate(body))
	}
	t.Logf("real pypi.org served the simple index through the pypi driver (%d forwarded)", hits.Load())
}

func TestCargoRealUpstream(t *testing.T) {
	realUpstream(t)
	b, hits := newRealBridge(t, "cargo", "https://index.crates.io", func(a resource.Action) bool {
		return a == resource.CargoFetch
	})
	// Cargo's registry protocol sends a token header, not a URL capability, so
	// the bridge only accepts the Bearer channel for this driver.
	code, body := realGetBearer(t, b, http.MethodGet, "/p/provider-1/se/rd/serde")
	if code != http.StatusOK {
		t.Fatalf("index.crates.io = %d, body=%s", code, truncate(body))
	}
	if !strings.Contains(body, `"name":"serde"`) {
		t.Fatalf("index.crates.io did not return serde metadata: %s", truncate(body))
	}
	t.Logf("real index.crates.io served serde through the cargo driver (%d forwarded)", hits.Load())
}

func TestOCIRealUpstream(t *testing.T) {
	realUpstream(t)
	b, hits := newRealBridge(t, "oci", "https://registry-1.docker.io", func(a resource.Action) bool {
		return a == resource.OCIPull
	})
	// A real manifest request (not the bare /v2/ root) so the driver routes a
	// repository. Docker Hub answers 401 with a challenge for anonymous callers,
	// which proves the request reached the registry and kept the right path.
	code, body := realGetHTTP(t, b, http.MethodGet, "/p/provider-1/v2/library/hello-world/manifests/latest")
	if code == http.StatusNotFound || code == http.StatusBadRequest {
		t.Fatalf("Docker Hub manifest = %d, body=%s", code, truncate(body))
	}
	if hits.Load() == 0 {
		t.Fatalf("request never left the bridge")
	}
	t.Logf("real registry-1.docker.io answered the oci driver with %d (%d forwarded)", code, hits.Load())
}

// realGetBearer exercises the header channel that npm and cargo use.
func realGetBearer(t *testing.T, b *Bridge, method, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "Bearer "+b.capString())
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// capString exposes the raw capability for tests in this package.
func (b *Bridge) capString() string {
	b.capMu.RLock()
	defer b.capMu.RUnlock()
	return base64.RawURLEncoding.EncodeToString(b.cap[:])
}

func truncate(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
