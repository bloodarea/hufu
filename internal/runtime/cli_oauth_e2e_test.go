// The real CLI goes through hufud, which refreshes a synthetic OAuth2 token
// at an isolated HTTPS issuer before forwarding to a local Git upstream.
package runtime

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func verifyCLIOAuthGit(t *testing.T, db *sql.DB, deviceID string, env []string, gitHandler http.Handler, run func(...string) string) {
	t.Helper()
	const fixtureRefresh = "local-test-git-refresh"
	const fixtureAccess = "local-test-git-access"
	var authHits, gitHits atomic.Int64
	var invalid atomic.Bool
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit := authHits.Add(1)
		expected := fixtureRefresh
		if hit > 1 {
			expected = "local-next"
		}
		if r.Method != http.MethodPost || r.URL.Path != "/oauth/token" || r.ParseForm() != nil ||
			r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != expected || r.Form.Get("client_secret") != "local-confidential" || r.Form.Get("client_id") != "local-client" {
			invalid.Store(true)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"refresh_token": "local-next", "access_token": fixtureAccess, "token_type": "Bearer", "expires_in": 60})
	}))
	defer issuer.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gitHits.Add(1)
		user, pass, ok := r.BasicAuth()
		if !ok || user != "oauth2" || pass != fixtureAccess {
			invalid.Store(true)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gitHandler.ServeHTTP(w, r)
	}))
	defer upstream.Close()
	// The parent binary integration passes a file with httptest's loopback
	// certificate to hufud. No production TLS settings are bypassed.
	config, err := json.Marshal(map[string]any{"token_url": issuer.URL + "/oauth/token", "client_id": "local-client", "auth_scheme": "Basic", "allow_private_network": true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-oauth','cli-oauth','oauth2git',?,?,0,0)`, upstream.URL, string(config)); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "cli-oauth", `{"refresh_token":"local-test-git-refresh","client_secret":"local-confidential"}`, env)
	if _, err = db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-oauth-policy',?,'cli-oauth','acme/demo','["git:pull"]','proxy',0,0)`, deviceID); err != nil {
		t.Fatal(err)
	}
	run("exec", "--provider", "cli-oauth", "--upstream", "https://hufu-oauth-fixture.invalid/", "--", "git", "ls-remote", "https://hufu-oauth-fixture.invalid/acme/demo.git")
	run("exec", "--provider", "cli-oauth", "--upstream", "https://hufu-oauth-fixture.invalid/", "--", "git", "ls-remote", "https://hufu-oauth-fixture.invalid/acme/demo.git")
	if invalid.Load() || authHits.Load() < 2 || gitHits.Load() == 0 {
		t.Fatal("OAuth2 Git refresh or authenticated upstream handoff missing")
	}
	t.Logf("OAuth2 Git E2E: local TLS issuer requests=%d, local authorized Git requests=%d", authHits.Load(), gitHits.Load())
}
