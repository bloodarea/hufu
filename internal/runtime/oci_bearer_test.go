// Tests that the runtime's OCI bearer source uses the authorized resource to
// scope the token it mints. The scope must come from the engine decision, never
// from anything the client sent, or a device could widen its own grant.
package runtime

import (
	"context"
	"fmt"
	"github.com/bloodarea/hufu/internal/provider/ocitoken"
	"github.com/bloodarea/hufu/internal/proxy"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func TestOCIScopeUsesAuthorizedResource(t *testing.T) {
	cases := []struct {
		name   string
		res    resource.Resource
		action resource.Action
		want   string
	}{
		{"pull", "library/hello-world", resource.OCIPull, "repository:library/hello-world:pull"},
		{"push needs pull too", "team/app", resource.OCIPush, "repository:team/app:pull,push"},
	}
	for _, tc := range cases {
		scope, ok := OCIScope(tc.res, tc.action)
		if !ok {
			t.Fatalf("%s: OCIScope refused a valid resource", tc.name)
		}
		if scope != tc.want {
			t.Fatalf("%s: scope = %q, want %q", tc.name, scope, tc.want)
		}
	}
}

// A resource name is interpolated into a token scope, so a name carrying a
// separator would inject an extra scope into the exchange.
func TestOCIScopeRejectsInjectedResource(t *testing.T) {
	for _, name := range []string{
		"a/b scope:x",
		"a:b",
		"",
		"/leading",
		"trailing/",
		"double//slash",
		"UPPER",
	} {
		if _, ok := OCIScope(resource.Resource(name), resource.OCIPull); ok {
			t.Fatalf("resource %q produced a scope but must be refused", name)
		}
	}
}

// An action outside the OCI verbs has no distribution scope, so it must not
// silently borrow pull.
func TestOCIScopeRejectsNonOCIAction(t *testing.T) {
	if _, ok := OCIScope("library/hello-world", resource.NPMInstall); ok {
		t.Fatalf("npm action produced an OCI scope")
	}
}

// Learn must reject a challenge whose realm is not approved, so the proxy does
// not retry with a credential that cannot be minted.
func TestOCIBearerLearnRejectsUnapprovedRealm(t *testing.T) {
	b := &ociBearer{scopes: []string{"repository:a/b:pull"}}
	b.config.RegistryHost = "registry.example.test"
	headers := http.Header{}
	headers.Set("Www-Authenticate", `Bearer realm="https://attacker.test/token"`)
	if b.Learn(headers) {
		t.Fatalf("Learn accepted an unapproved realm")
	}
	headers.Set("Www-Authenticate", `Bearer realm="https://registry.example.test/token"`)
	if !b.Learn(headers) {
		t.Fatalf("Learn refused the registry's own realm")
	}
}

func TestOCIBearerAuthorizationNeedsAChallenge(t *testing.T) {
	b := &ociBearer{pat: "pat", scopes: []string{"repository:a/b:pull"}}
	if _, err := b.Authorization(context.Background()); err == nil {
		t.Fatalf("Authorization minted a token without a challenge realm")
	}
}

// Exercise a real HTTP registry challenge, scoped HTTPS token exchange and
// authenticated manifest retry through the production forwarding path.
func TestOCIAuthenticatedManifestPullFixture(t *testing.T) {
	const path = "/v2/team/image/manifests/latest"
	const scope = "repository:team/image:pull"
	var tokenHits, manifests atomic.Int32
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		user, pass, ok := r.BasicAuth()
		if !ok || user != "fixture-user" || pass != "fixture-pat" || r.URL.Path != "/token" || r.URL.Query().Get("scope") != scope || r.URL.Query().Get("service") != "fixture-registry" {
			http.Error(w, "bad exchange", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"token":"fixture-issued","expires_in":300}`)
	}))
	defer issuer.Close()
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+issuer.URL+`/token",service="fixture-registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "Bearer fixture-issued" {
			http.Error(w, "bad registry token", http.StatusForbidden)
			return
		}
		manifests.Add(1)
		fmt.Fprint(w, `{"schemaVersion":2}`)
	}))
	defer registry.Close()
	ex := ocitoken.NewExchanger(issuer.Client().Transport)
	for range 2 {
		b := &ociBearer{exchanger: ex, pat: "fixture-pat", config: ocitoken.Config{RegistryHost: "registry.fixture", Username: "fixture-user", Scopes: []string{scope}, AllowedTokenHosts: []string{strings.TrimPrefix(issuer.URL, "https://")}}}
		p, err := proxy.New(proxy.Config{BaseURL: registry.URL, AllowPrivateNetwork: true, Bearer: b})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = req.WithContext(proxy.ContextWithDeviceID(req.Context(), "fixture-device"))
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		p.CloseIdleConnections()
		if w.Code != 200 || w.Body.String() != `{"schemaVersion":2}` {
			t.Fatalf("manifest: %d %s", w.Code, w.Body.String())
		}
	}
	if manifests.Load() != 2 || tokenHits.Load() != 1 {
		t.Fatalf("manifest=%d issuer=%d", manifests.Load(), tokenHits.Load())
	}
}

func TestOCIRegistryAuthorityRetainsNondefaultPort(t *testing.T) {
	if got := registryHost("https://registry.example:5443"); got != "registry.example:5443" {
		t.Fatalf("authority=%q", got)
	}
}

func TestOCIGuardedVendorBlobRedirect(t *testing.T) {
	cfg := proxy.Config{BaseURL: "https://ghcr.io"}
	configureOCIRedirects(&cfg, "org/allowed", resource.OCIPull)
	mustURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	from := mustURL("https://ghcr.io/v2/org/allowed/blobs/sha256:abc")
	if !cfg.RedirectGuard(from, mustURL("https://pkg-containers.githubusercontent.com/blob?signed=1")) {
		t.Fatal("approved vendor blob CDN denied")
	}
	for _, target := range []string{"http://pkg-containers.githubusercontent.com/blob", "https://pkg-containers.githubusercontent.com.evil.test/blob", "https://ghcr.io/v2/org/denied/blobs/sha256:abc"} {
		if cfg.RedirectGuard(from, mustURL(target)) {
			t.Fatal("unapproved redirect accepted")
		}
	}
}

func TestOCIPublicProviderOnlyPermitsPull(t *testing.T) {
	p := providerCredentialRow{base: "https://registry-1.docker.io", config: providerRuntimeConfig{Driver: "oci", OCIAnonymous: true}}
	r := new(Runtime)
	cfg, header, err := registryCredential(p, anonymousOCICredential, "", "library/alpine", resource.OCIPull, r)
	if err != nil || header != "" || cfg.Bearer == nil {
		t.Fatal("missing anonymous pull source")
	}
	if _, _, err = registryCredential(p, anonymousOCICredential, "", "library/alpine", resource.OCIPush, r); err == nil {
		t.Fatal("anonymous write allowed")
	}
}

func TestAdminOCIPublicConnectionCanReceiveCredentials(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	const path = "/api/v1/providers"
	provider := c.call(t, "POST", path,
		`{"name":"registry-test","kind":"registry","base_url":"https://ghcr.io","config":{"driver":"oci"}}`, 201)
	id := wireID(t, provider)
	row, err := c.r.providerCredentialRow(t.Context(), id)
	if err != nil || !row.config.OCIAnonymous {
		t.Fatal("expected public-only provider")
	}
	token := credentialTestValue(t)
	user := "registry-fixture-reader"
	credential := wireJSON(t, map[string]string{"username": user, "token": token})
	c.call(t, "PUT", path+"/"+id+"/credentials", wireJSON(t, map[string]string{"credential": credential}), 204)
	row, err = c.r.providerCredentialRow(t.Context(), id)
	if err != nil || row.config.OCIAnonymous {
		t.Fatal("public-only mode not cleared after credential replacement")
	}
	assertWireNoSecrets(t, c.call(t, "GET", path, "", 200).Body.Bytes(), []string{token, user})
	var n int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM policies WHERE provider_id=?`, id).Scan(&n); err != nil || n != 0 {
		t.Fatal("replacing credentials must not create device permissions")
	}
}
