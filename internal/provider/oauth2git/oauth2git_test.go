// OAuth2 Git is a proxy driver whose stored credential is a refresh token, so
// the invariants that matter are: the refresh token and the access token never
// leave the server, an expired token is refreshed before use, a rejected refresh
// is not retried forever, and a redirect cannot carry the client secret elsewhere.
package oauth2git_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/provider/oauth2git"
)

func tokenServer(t *testing.T, refreshCalls *atomic.Int64, expiresIn int64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") == "" {
			http.Error(w, "invalid_request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access-" + r.Form.Get("refresh_token"),
			"token_type":   "bearer",
			"expires_in":   expiresIn,
			"scope":        "read_repository",
		})
	}))
}

func TestRefreshIssuesTokenAndCaches(t *testing.T) {
	var calls atomic.Int64
	server := tokenServer(t, &calls, 3600)
	defer server.Close()

	cfg := oauth2git.Config{TokenURL: server.URL + "/token", ClientID: "client-id"}
	r := newTestRefresher(t, cfg, server.Client())

	token, err := r.AccessToken(context.Background(), "refresh-1")
	if err != nil {
		t.Fatal(err)
	}
	if token.Value != "access-refresh-1" || !token.Valid(time.Now()) {
		t.Fatalf("token = %+v, want a valid access token", token)
	}
	// A second call inside the expiry window must not hit the platform again.
	if _, err := r.AccessToken(context.Background(), "refresh-1"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1 (the cached token should be reused)", calls.Load())
	}
}

// newTestRefresher targets a loopback httptest server, which is http:// so the
// production constructor correctly refuses it. The unsafe constructor exists
// solely for that case; an https endpoint goes through the normal constructor.
func newTestRefresher(t *testing.T, cfg oauth2git.Config, client *http.Client) *oauth2git.Refresher {
	t.Helper()
	if strings.HasPrefix(cfg.TokenURL, "https://") {
		r, err := oauth2git.NewRefresher(cfg, client)
		if err != nil {
			t.Fatalf("NewRefresher rejected a valid https endpoint: %v", err)
		}
		return r
	}
	if _, err := oauth2git.NewRefresher(cfg, client); err == nil {
		t.Fatalf("NewRefresher accepted a non-TLS token endpoint %q", cfg.TokenURL)
	}
	return oauth2git.NewUnsafeRefresher(cfg, client)
}

func TestExpiredTokenTriggersSecondRefresh(t *testing.T) {
	var calls atomic.Int64
	server := tokenServer(t, &calls, 1)
	defer server.Close()
	// Expiry is computed from the injected clock, so a forward jump forces a
	// refresh on the next call without sleeping.
	now := time.Now()
	r := newTestRefresher(t, oauth2git.Config{TokenURL: server.URL + "/token", ClientID: "cid"}, server.Client())
	r.SetClock(func() time.Time { return now })
	if _, err := r.AccessToken(context.Background(), "refresh-x"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if _, err := r.AccessToken(context.Background(), "refresh-x"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("refresh calls = %d, want 2 after the token expired", calls.Load())
	}
}

func TestRejectedRefreshIsNotRetried(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	}))
	defer server.Close()

	r := newTestRefresher(t, oauth2git.Config{TokenURL: server.URL + "/token", ClientID: "cid"}, server.Client())
	for i := 0; i < 3; i++ {
		if _, err := r.AccessToken(context.Background(), "dead-refresh"); err != oauth2git.ErrRefreshDenied {
			t.Fatalf("attempt %d error = %v, want ErrRefreshDenied", i, err)
		}
	}
	// A denied refresh token cannot become valid by retrying, so it must not keep
	// hammering the platform.
	if calls.Load() != 1 {
		t.Fatalf("platform calls = %d, want 1 for a denied refresh token", calls.Load())
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "" || r.URL.Query().Get("secret") != "" {
			leaked.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"?secret=client-secret", http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	r := newTestRefresher(t, oauth2git.Config{TokenURL: source.URL + "/token", ClientID: "cid"}, source.Client())
	if _, err := r.AccessToken(context.Background(), "refresh"); err == nil {
		t.Fatal("refresher followed a redirect and treated it as success")
	}
	if leaked.Load() {
		t.Fatal("client secret reached the redirect target")
	}
}

func TestAuthorizationHeadersPerScheme(t *testing.T) {
	r := newTestRefresher(t, oauth2git.Config{TokenURL: "https://example.invalid/token", ClientID: "cid"}, nil)
	token := oauth2git.Token{Value: "abc"}
	if got := r.Authorization(token); !strings.HasPrefix(got, "Bearer ") {
		t.Fatalf("default scheme = %q, want Bearer", got)
	}
	basic, err := oauth2git.NewRefresher(oauth2git.Config{
		TokenURL: "https://example.invalid/token", ClientID: "cid", AuthScheme: "Basic", Username: "oauth2",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := basic.Authorization(token); !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("basic scheme = %q, want Basic", got)
	}
}

func TestErrorsNeverCarrySecrets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("access-token=leaked-value"))
	}))
	defer server.Close()
	r := newTestRefresher(t, oauth2git.Config{TokenURL: server.URL + "/token", ClientID: "cid"}, server.Client())
	_, err := r.AccessToken(context.Background(), "refresh-secret")
	if err == nil {
		t.Fatal("expected a refresh failure")
	}
	for _, secret := range []string{"leaked-value", "refresh-secret"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked %q: %v", secret, err)
		}
	}
}
