// Registry discovery tests cover scoped registry discovery and Gems client URLs.
package bridge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScopedRegistryDiscovery(t *testing.T) {
	for _, tc := range []struct{ driver, path, endpoint string }{
		{"nuget", "/v3/index.json", "/v3-flatcontainer/"},
		{"composer", "/packages.json", "/p2/%package%.json"},
	} {
		t.Run(tc.driver, func(t *testing.T) {
			var forwards atomic.Uint64
			b, _ := newDriverBridge(t, tc.driver, &forwards, false)
			run := func(method, url string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, url, nil)
				req.RemoteAddr = "127.0.0.1:80"
				req.Host = "untrusted.invalid"
				rec := httptest.NewRecorder()
				b.ServeHTTP(rec, req)
				return rec
			}
			rec := run("GET", b.ClientURL(tc.path))
			body := rec.Body.String()
			if rec.Code != 200 || !json.Valid(rec.Body.Bytes()) || !strings.Contains(body, b.ClientURL(tc.endpoint)) || strings.Contains(body, "untrusted.invalid") {
				t.Fatal("invalid discovery")
			}
			if run("GET", b.EndpointURL(tc.path)).Code != http.StatusUnauthorized || run("POST", b.ClientURL(tc.path)).Code != http.StatusMethodNotAllowed || forwards.Load() != 0 {
				t.Fatal("discovery authorization or upstream isolation failed")
			}
		})
	}
}

func TestGemsClientURLCanReadScopedGemspec(t *testing.T) {
	var forwards atomic.Uint64
	b, _ := newDriverBridge(t, "gems", &forwards, false)
	// This fixture has no granted RubyGems action. An authenticated URL must
	// reach the permission check (403), not fail the capability check (401).
	req := httptest.NewRequest("GET", b.ClientURL("/quick/Marshal.4.8/rails-7.1.0.gemspec.rz"), nil)
	req.RemoteAddr = "127.0.0.1:80"
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || forwards.Load() != 0 {
		t.Fatal("unexpected scoped gemspec access")
	}
}
