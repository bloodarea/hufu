// Admin OAuth Git tests cover browser onboarding for Git OAuth providers.
package runtime

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/admin"
	"time"
)

func TestOAuthGitBrowserOnboarding(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	var challenge string
	requests := 0
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		requests++
		if q.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
		hash := sha256.Sum256([]byte(q.Form.Get("code_verifier")))
		if q.URL.Path != "/oauth/token" || q.Form.Get("grant_type") != "authorization_code" || q.Form.Get("code") != "fixture-code" || q.Form.Get("redirect_uri") != c.r.adminURL+oauthGitCallback || q.Form.Get("client_secret") != "fixture-client-secret" || challenge != base64.RawURLEncoding.EncodeToString(hash[:]) {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "fixture-access", "refresh_token": "fixture-refresh", "token_type": "Bearer", "expires_in": 60})
	}))
	defer issuer.Close()
	c.r.oauthGitHTTPClient = issuer.Client()
	create := wireJSON(t, map[string]any{"authorization_url": issuer.URL + "/oauth/authorize", "client_secret": "fixture-client-secret", "provider": map[string]any{"kind": "oauth2git", "name": "fixture-provider", "base_url": issuer.URL, "config": map[string]any{"client_id": "fixture-client", "token_url": issuer.URL + "/oauth/token", "scopes": []string{"read_repository"}}}})
	var out map[string]string
	begin := c.call(t, "POST", "/api/v1/providers/oauth/git/begin", create, 200)
	if json.Unmarshal(begin.Body.Bytes(), &out) != nil || strings.Contains(begin.Body.String(), "fixture-client-secret") {
		t.Fatal("unexpected begin response")
	}
	u, e := url.Parse(out["authorization_url"])
	if e != nil {
		t.Fatal(e)
	}
	challenge = u.Query().Get("code_challenge")
	state := u.Query().Get("state")
	if challenge == "" || state == "" || u.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("missing PKCE")
	}
	callback := c.request("GET", oauthGitCallback+"?state="+state+"&code=fixture-code", "", false, false)
	if callback.Code != 200 || callback.Header().Get("Referrer-Policy") != "strict-origin" || strings.Contains(callback.Body.String(), state) {
		t.Fatal("callback did not serve inert page")
	}
	path := "/api/v1/providers/oauth/git/finish"
	body := wireJSON(t, map[string]string{"state": state, "code": "fixture-code"})
	other := *c
	other.sid, other.csrf, e = admin.IssueSession(t.Context(), c.r.adminSessions, "test-admin", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	other.step(t, true)
	other.call(t, "POST", path, body, 400)
	if bad := c.request("POST", path, body, true, false); bad.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	finished := c.call(t, "POST", path, body, 201)
	id := wireID(t, finished)
	row, e := c.r.providerCredentialRow(t.Context(), id)
	if e != nil {
		t.Fatal(e)
	}
	plain, e := c.r.decryptProvider(t.Context(), id, row)
	defer clear(plain)
	if e != nil || !strings.Contains(string(plain), "fixture-refresh") || !strings.Contains(string(plain), "fixture-client-secret") || strings.Contains(finished.Body.String(), "fixture-refresh") {
		t.Fatal("OAuth credential not stored write-only")
	}
	c.call(t, "POST", path, body, 400)
	// Provider refusal consumes a valid state without contacting the endpoint.
	begin = c.call(t, "POST", "/api/v1/providers/oauth/git/begin", create, 200)
	if json.Unmarshal(begin.Body.Bytes(), &out) != nil {
		t.Fatal("invalid begin response")
	}
	u, e = url.Parse(out["authorization_url"])
	if e != nil {
		t.Fatal(e)
	}
	refusedState := u.Query().Get("state")
	c.call(t, "POST", path, wireJSON(t, map[string]any{"state": refusedState, "denied": true}), 400)
	c.call(t, "POST", path, wireJSON(t, map[string]string{"state": refusedState, "code": "fixture-code"}), 400)
	c.call(t, "POST", "/api/v1/providers/oauth/git/begin", strings.Replace(create, issuer.URL+"/oauth/authorize", "https://different.invalid/oauth/authorize", 1), 400)
	if bad := c.request("GET", "/oauth/git/%63allback?code=fixture-code", "", false, false); bad.Code != 404 {
		t.Fatal("nonexact callback accepted")
	}

	if requests != 1 {
		t.Fatal("unexpected authorization exchanges")
	}
}
