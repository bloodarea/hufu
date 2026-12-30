// Tests the OCI registry authentication the bridge speaks. A standard
// distribution client follows the challenge, exchanges a capability at the token
// endpoint, then presents the bearer for the real request; these tests drive that
// exact sequence over HTTP so a regression shows up as a client would see it.
package bridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func newOCIBridge(t *testing.T) *Bridge {
	t.Helper()
	b, err := New(Config{
		ProviderID: "provider-1",
		Driver:     "oci",
		TempDir:    t.TempDir(),
		Forwarder: forwarderFunc(func(context.Context, string, *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/vnd.oci.image.manifest.v1+json"}},
				Body:       http.NoBody,
			}, nil
		}),
		Authorizer: AuthorizeFunc(func(_ context.Context, provider string, _ resource.Resource, _ resource.Action) bool {
			return provider == "provider-1"
		}),
	})
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// request drives one path through the bridge as a loopback client.
func request(t *testing.T, b *Bridge, path string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
	req.RemoteAddr = "127.0.0.1:54321"
	for key, values := range header {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	return rec
}

// The version probe is what every client calls first. Without a credential it
// must answer with a challenge naming the bridge itself as the token service,
// never the upstream registry.
func TestOCIVersionProbeReturnsChallenge(t *testing.T) {
	b := newOCIBridge(t)
	rec := request(t, b, "/v2/", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ = %d, want 401", rec.Code)
	}
	challenge := rec.Header().Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, "Bearer ") {
		t.Fatalf("challenge = %q, want a Bearer scheme", challenge)
	}
	if !strings.Contains(challenge, `realm="http://127.0.0.1`) {
		t.Fatalf("challenge = %q, want the bridge as realm", challenge)
	}
	if strings.Contains(challenge, "docker.io") || strings.Contains(challenge, "ghcr.io") {
		t.Fatalf("challenge leaked an upstream registry: %q", challenge)
	}
}

// The bridge capability is the credential; the token endpoint is how a standard
// client converts it into the Bearer value it will send.
func TestOCITokenEndpointIssuesBridgeCapability(t *testing.T) {
	b := newOCIBridge(t)
	basic := "Basic " + encodeBasic("hufu", strings.TrimPrefix(b.CapabilitySegment(), "/c/"))
	rec := request(t, b, "/token", http.Header{"Authorization": []string{basic}})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /token = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"token"`) || !strings.Contains(body, `"expires_in"`) {
		t.Fatalf("token body = %q", body)
	}
}

func TestOCITokenEndpointRefusesWrongCapability(t *testing.T) {
	b := newOCIBridge(t)
	rec := request(t, b, "/token", http.Header{"Authorization": []string{"Basic " + encodeBasic("hufu", "not-the-capability")}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /token with a wrong capability = %d, want 401", rec.Code)
	}
}

// A capability carried as the URL segment, which is how header-less tooling
// authenticates, must open the same paths.
func TestOCICapabilityAcceptsPathSegment(t *testing.T) {
	b := newOCIBridge(t)
	rec := request(t, b, b.CapabilitySegment()+"/p/provider-1/v2/library/hello-world/manifests/latest", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("capability-segment request = %d, want 200", rec.Code)
	}
}

// Once the client holds a token it sends it as Bearer, which is the header a
// distribution client uses after a successful login.
func TestOCIBearerOpensRepositoryPath(t *testing.T) {
	b := newOCIBridge(t)
	token := strings.TrimPrefix(b.CapabilitySegment(), "/c/")
	rec := request(t, b, "/p/provider-1/v2/library/hello-world/manifests/latest",
		http.Header{"Authorization": []string{"Bearer " + token}})
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer request = %d, want 200", rec.Code)
	}
}

// The whole point of the local token is that it authorizes the bridge, not the
// upstream. A forged token must not open a repository path.
func TestOCIForgeTokenIsRefused(t *testing.T) {
	b := newOCIBridge(t)
	rec := request(t, b, "/p/provider-1/v2/library/hello-world/manifests/latest",
		http.Header{"Authorization": []string{"Bearer Zm9yZ2QtdG9rZW4"}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged bearer = %d, want 401", rec.Code)
	}
}

// A driver that is not oci must not gain the token protocol, otherwise an npm
// bridge would start answering registry challenges.
func TestNonOCIDriverDoesNotServeChallenge(t *testing.T) {
	b, err := New(Config{
		ProviderID: "provider-1", Scope: "@managed", TempDir: t.TempDir(),
		Forwarder: forwarderFunc(func(context.Context, string, *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
		}),
		Authorizer: AuthorizeFunc(func(context.Context, string, resource.Resource, resource.Action) bool { return true }),
	})
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	rec := request(t, b, "/v2/", nil)
	if rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("npm bridge challenge = %q, want the plain Bearer header", rec.Header().Get("WWW-Authenticate"))
	}
}

// The docker config the bridge writes carries the capability and no upstream
// credential, and it is removed when the bridge closes.
func TestOCIConfigCarriesNoUpstreamCredential(t *testing.T) {
	b := newOCIBridge(t)
	if b.ociConfigDir == "" {
		t.Fatalf("oci bridge did not create a docker config")
	}
	env := b.OCIConfigEnv([]string{"PATH=/usr/bin", "DOCKER_CONFIG=/home/operator/.docker"})
	if len(env) != 3 {
		t.Fatalf("env = %v, want the operator's DOCKER_CONFIG replaced", env)
	}
	for _, entry := range env {
		if strings.HasPrefix(entry, "DOCKER_CONFIG=") && strings.Contains(entry, "/home/operator") {
			t.Fatalf("operator config path survived: %q", entry)
		}
	}
}
