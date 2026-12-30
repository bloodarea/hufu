// The registry drivers share one bridge, so these cases prove that a bridge
// created for one ecosystem refuses another ecosystem's paths and verbs. They
// use the same loopback capability contract as the npm cases.
package bridge

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func newDriverBridge(t *testing.T, driver string, forwarded *atomic.Uint64, allowWrites bool) (*Bridge, string) {
	t.Helper()
	b, err := New(Config{
		ProviderID: "provider-1",
		Driver:     driver,
		TempDir:    t.TempDir(),
		Forwarder: forwarderFunc(func(_ context.Context, _ string, _ *http.Request) (*http.Response, error) {
			requested := forwarded
			if requested != nil {
				requested.Add(1)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
		}),
		Authorizer: AuthorizeFunc(func(_ context.Context, provider string, _ resource.Resource, action resource.Action) bool {
			if provider != "provider-1" {
				return false
			}
			switch driver {
			case "pypi":
				return action == resource.PyPIFetch || allowWrites && action == resource.PyPIPublish
			case "cargo":
				return action == resource.CargoFetch || allowWrites && action == resource.CargoPublish
			case "oci":
				return action == resource.OCIPull || allowWrites && action == resource.OCIPush
			}
			return false
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	capability := base64.RawURLEncoding.EncodeToString(b.cap[:])
	return b, capability
}

func driverRequest(b *Bridge, capability, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1/p/provider-1"+path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "Bearer "+capability)
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	return rec
}

func TestBridgePyPIRoutesAndRefusesPublish(t *testing.T) {
	var forwarded atomic.Uint64
	b, capability := newDriverBridge(t, "pypi", &forwarded, false)

	if rec := driverRequest(b, capability, http.MethodGet, "/simple/requests"); rec.Code != http.StatusOK {
		t.Fatalf("pypi simple read = %d, want 200", rec.Code)
	}
	if forwarded.Load() != 1 {
		t.Fatalf("pypi read forwarded %d time(s), want 1", forwarded.Load())
	}
	// Publishing to the simple index is never a valid upload.
	if rec := driverRequest(b, capability, http.MethodPost, "/simple/newpkg"); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid pypi publish route = %d, want 400", rec.Code)
	}
	// npm's package shape must not resolve as a PyPI resource.
	if rec := driverRequest(b, capability, http.MethodGet, "/@scope/pkg"); rec.Code != http.StatusBadRequest {
		t.Fatalf("npm path on a pypi bridge = %d, want 400", rec.Code)
	}
}

func TestBridgeOCIRoutesAndRefusesPush(t *testing.T) {
	var forwarded atomic.Uint64
	b, capability := newDriverBridge(t, "oci", &forwarded, false)

	if rec := driverRequest(b, capability, http.MethodGet, "/v2/library/hello-world/manifests/latest"); rec.Code != http.StatusOK {
		t.Fatalf("oci manifest pull = %d, want 200", rec.Code)
	}
	if rec := driverRequest(b, capability, http.MethodPut, "/v2/library/hello-world/manifests/latest"); rec.Code != http.StatusForbidden {
		t.Fatalf("oci push without opt-in = %d, want 403", rec.Code)
	}
	// A PyPI path on an OCI bridge is not a valid repository address.
	if rec := driverRequest(b, capability, http.MethodGet, "/simple/requests"); rec.Code != http.StatusBadRequest {
		t.Fatalf("pypi path on an oci bridge = %d, want 400", rec.Code)
	}
}

func TestBridgeCargoRoutesIndexOnly(t *testing.T) {
	var forwarded atomic.Uint64
	b, capability := newDriverBridge(t, "cargo", &forwarded, false)

	if rec := driverRequest(b, capability, http.MethodGet, "/se/rd/serde"); rec.Code != http.StatusOK {
		t.Fatalf("cargo index read = %d, want 200", rec.Code)
	}
	// The index config is not a crate and must not be proxied.
	if rec := driverRequest(b, capability, http.MethodGet, "/config.json"); rec.Code != http.StatusOK || forwarded.Load() != 1 {
		t.Fatalf("cargo config.json = %d, want locally generated config", rec.Code)
	}
}

func TestBridgeRejectsUnknownDriver(t *testing.T) {
	if _, err := New(Config{ProviderID: "provider-1", Driver: "unknown", TempDir: t.TempDir(),
		Forwarder: forwarderFunc(func(context.Context, string, *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
		})}); err == nil {
		t.Fatalf("bridge accepted an unknown driver instead of failing closed")
	}
}
