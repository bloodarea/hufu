// Tests the OCI token exchange against a local stub token service. No real
// registry credential is used, and every exchange stays on loopback.
package ocitoken

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The realm allowlist is the defence that stops a hostile registry from
// collecting the PAT, so it is tested before anything that can send it.
func TestParseChallengeRejectsNonBearerAndInsecureRealms(t *testing.T) {
	cases := []struct {
		name   string
		header []string
	}{
		{"basic scheme", []string{`Basic realm="https://auth.example.test/token"`}},
		{"no realm", []string{`Bearer service="registry.example.test"`}},
		{"plain http realm", []string{`Bearer realm="http://auth.example.test/token"`}},
		{"relative realm", []string{`Bearer realm="/token"`}},
		{"realm with credentials", []string{`Bearer realm="https://user:pass@auth.example.test/token"`}},
		{"realm with query", []string{`Bearer realm="https://auth.example.test/token?x=1"`}},
		{"realm with fragment", []string{`Bearer realm="https://auth.example.test/token#f"`}},
	}
	for _, tc := range cases {
		header := http.Header{}
		for _, value := range tc.header {
			header.Add("Www-Authenticate", value)
		}
		if _, err := ParseChallenge(header); !errors.Is(err, ErrChallenge) {
			t.Fatalf("%s: ParseChallenge = %v, want ErrChallenge", tc.name, err)
		}
	}
}

func TestParseChallengeReadsRealmAndService(t *testing.T) {
	header := http.Header{}
	header.Set("Www-Authenticate", `Bearer realm="https://auth.example.test/token",service="registry.example.test"`)
	ch, err := ParseChallenge(header)
	if err != nil {
		t.Fatalf("ParseChallenge = %v", err)
	}
	if ch.Realm != "https://auth.example.test/token" || ch.Service != "registry.example.test" {
		t.Fatalf("challenge = %+v", ch)
	}
}

// A realm is server-chosen input. Only an exact approved authority may receive
// the credential; near matches must not, because a suffix rule would accept
// lookalikes such as auth.example.test.attacker.test.
func TestRealmAllowedRequiresExactApprovedHost(t *testing.T) {
	cfg := Config{RegistryHost: "registry.example.test", AllowedTokenHosts: []string{"auth.example.test"}}
	allowed := Challenge{Realm: "https://auth.example.test/token"}
	if !RealmAllowed(allowed, cfg) {
		t.Fatalf("approved token host was refused")
	}
	if !RealmAllowed(Challenge{Realm: "https://registry.example.test/token"}, cfg) {
		t.Fatalf("same-host realm was refused")
	}
	for _, realm := range []string{
		"https://auth.example.test.attacker.test/token",
		"https://attacker.test/token",
		"https://auth.example.test:8443/token",
		"http://auth.example.test/token",
	} {
		if RealmAllowed(Challenge{Realm: realm}, cfg) {
			t.Fatalf("realm %q was allowed but must be refused", realm)
		}
	}
}

// A self-hosted registry serves its token endpoint on its own port, so the
// approved authority has to distinguish ports rather than collapse them.
func TestRealmAllowedHonoursExplicitPort(t *testing.T) {
	cfg := Config{AllowedTokenHosts: []string{"auth.example.test:8443"}}
	if !RealmAllowed(Challenge{Realm: "https://auth.example.test:8443/token"}, cfg) {
		t.Fatalf("explicitly approved port was refused")
	}
	for _, realm := range []string{
		"https://auth.example.test:9443/token",
		"https://auth.example.test/token",
	} {
		if RealmAllowed(Challenge{Realm: realm}, cfg) {
			t.Fatalf("realm %q was allowed but the approved authority names :8443", realm)
		}
	}
}

// usesPendingCredential runs an exchange against a stub issuer and reports how
// many requests the stub received.
func newIssuer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

func exchangeAgainst(t *testing.T, server *httptest.Server, cfg Config, pat string) (string, error) {
	t.Helper()
	ch := mustChallenge(t, server)
	cfg.AllowedTokenHosts = []string{strings.TrimPrefix(server.URL, "https://")}
	return NewExchanger(server.Client().Transport).Token(context.Background(), ch, cfg, pat)
}

// mustChallenge parses the challenge a stub server advertises for itself.
func mustChallenge(t *testing.T, server *httptest.Server) Challenge {
	t.Helper()
	ch, err := ParseChallenge(http.Header{"Www-Authenticate": []string{`Bearer realm="` + server.URL + `/token"`}})
	if err != nil {
		t.Fatalf("challenge parse: %v", err)
	}
	return ch
}

func TestTokenCachesUntilExpiry(t *testing.T) {
	server, hits := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"issued-token","expires_in":3600}`))
	})
	cfg := Config{Username: "hufu-token", Scopes: []string{"repository:library/hello-world:pull"},
		AllowedTokenHosts: []string{strings.TrimPrefix(server.URL, "https://")}}
	exchanger := NewExchanger(server.Client().Transport)
	ch := mustChallenge(t, server)
	first, err := exchanger.Token(context.Background(), ch, cfg, "pat")
	if err != nil {
		t.Fatalf("first exchange: %v", err)
	}
	second, err := exchanger.Token(context.Background(), ch, cfg, "pat")
	if err != nil {
		t.Fatalf("second exchange: %v", err)
	}
	if first != "issued-token" || second != first {
		t.Fatalf("token = %q / %q", first, second)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("token service hits = %d, want 1 (the second call must be cached)", got)
	}
}

func TestTokenDenialIsCachedAndNotRetried(t *testing.T) {
	server, hits := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusUnauthorized)
	})
	cfg := Config{Username: "hufu-token", Scopes: []string{"repository:library/hello-world:pull"},
		AllowedTokenHosts: []string{strings.TrimPrefix(server.URL, "https://")}}
	exchanger := NewExchanger(server.Client().Transport)
	ch := mustChallenge(t, server)
	if _, err := exchanger.Token(context.Background(), ch, cfg, "bad-pat"); !errors.Is(err, ErrTokenDenied) {
		t.Fatalf("denial = %v, want ErrTokenDenied", err)
	}
	if _, err := exchanger.Token(context.Background(), ch, cfg, "bad-pat"); !errors.Is(err, ErrTokenDenied) {
		t.Fatalf("second denial = %v, want ErrTokenDenied", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("token service hits = %d, want 1 (a denial must not be retried per request)", got)
	}
}

func TestTokenDistinguishesScopes(t *testing.T) {
	server, hits := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"scope-` + r.URL.Query().Get("scope") + `","expires_in":3600}`))
	})
	base := Config{Username: "hufu-token"}
	pullCfg := base
	pullCfg.Scopes = []string{"repository:a/one:pull"}
	pushCfg := base
	pushCfg.Scopes = []string{"repository:a/two:pull,push"}
	pullToken, err := exchangeAgainst(t, server, pullCfg, "pat")
	if err != nil {
		t.Fatalf("pull exchange: %v", err)
	}
	pushToken, err := exchangeAgainst(t, server, pushCfg, "pat")
	if err != nil {
		t.Fatalf("push exchange: %v", err)
	}
	if pullToken == pushToken {
		t.Fatalf("a token minted for one scope was reused for another")
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("token service hits = %d, want 2 distinct scopes", got)
	}
}

func TestTokenIsUnavailableWithoutScopes(t *testing.T) {
	server, hits := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("token service must not be contacted without a scope")
	})
	if _, err := exchangeAgainst(t, server, Config{Username: "u"}, "pat"); !errors.Is(err, ErrTokenDenied) {
		t.Fatalf("no-scope exchange = %v, want ErrTokenDenied", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("token service hits = %d, want 0", got)
	}
}

func TestMalformedTokenResponseIsRefused(t *testing.T) {
	for _, body := range []string{`{}`, `{"token":""}`, `not json`, `{"token":"a"}{"token":"b"}`} {
		server, _ := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		})
		cfg := Config{Username: "u", Scopes: []string{"repository:a/b:pull"}}
		if _, err := exchangeAgainst(t, server, cfg, "pat"); !errors.Is(err, ErrTokenMalformed) {
			t.Fatalf("body %q = %v, want ErrTokenMalformed", body, err)
		}
	}
}

func TestExchangeDoesNotFollowRedirect(t *testing.T) {
	var redirected atomic.Int64
	server, _ := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.test/token", http.StatusFound)
		redirected.Add(1)
	})
	cfg := Config{Username: "u", Scopes: []string{"repository:a/b:pull"}}
	_, err := exchangeAgainst(t, server, cfg, "pat")
	if err == nil {
		t.Fatalf("a redirecting token service must fail, so the PAT is never resent")
	}
	if strings.Contains(err.Error(), "pat") {
		t.Fatalf("error text echoed the credential: %q", err)
	}
	if got := redirected.Load(); got != 1 {
		t.Fatalf("redirect handler ran %d times, want 1", got)
	}
}

func TestInvalidateForcesReExchange(t *testing.T) {
	server, hits := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"t","expires_in":3600}`))
	})
	cfg := Config{Username: "u", Scopes: []string{"repository:a/b:pull"}}
	ch, err := ParseChallenge(http.Header{"Www-Authenticate": []string{`Bearer realm="` + server.URL + `/token"`}})
	if err != nil {
		t.Fatalf("challenge parse: %v", err)
	}
	exchanger := NewExchanger(server.Client().Transport)
	cfg.AllowedTokenHosts = []string{strings.TrimPrefix(server.URL, "https://")}
	if _, err := exchanger.Token(context.Background(), ch, cfg, "pat"); err != nil {
		t.Fatalf("first exchange: %v", err)
	}
	exchanger.Invalidate(ch, cfg, "pat")
	if _, err := exchanger.Token(context.Background(), ch, cfg, "pat"); err != nil {
		t.Fatalf("second exchange: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("token service hits = %d, want 2 after Invalidate", got)
	}
}

func TestCredentialRotationUsesNewExchange(t *testing.T) {
	server, hits := newIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		user, pat, ok := r.BasicAuth()
		if !ok || user != "fixture" || (pat != "first" && pat != "second") {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "issued-" + pat, "expires_in": 600})
	})
	cfg := Config{Username: "fixture", RegistryHost: "registry.example", AllowedTokenHosts: []string{strings.TrimPrefix(server.URL, "https://")}, Scopes: []string{"repository:fixture/image:pull"}}
	exchanger := NewExchanger(server.Client().Transport)
	ch := mustChallenge(t, server)
	for _, pat := range []string{"first", "second", "second"} {
		got, err := exchanger.Token(context.Background(), ch, cfg, pat)
		if err != nil || got != "issued-"+pat {
			t.Fatal("rotation did not use the expected fixture credential", err)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("expected two exchanges, got %d", hits.Load())
	}
}

func TestAnonymousExchangeOnlyRequestsOnePullScope(t *testing.T) {
	var exchanges atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if r.Header.Get("Authorization") != "" || r.URL.Query().Get("scope") != "repository:library/alpine:pull" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"token":"anonymous-fixture","expires_in":300}`))
	}))
	defer server.Close()
	cfg := Config{AnonymousPull: true, RegistryHost: strings.TrimPrefix(server.URL, "https://"), Scopes: []string{"repository:library/alpine:pull"}}
	x := NewExchanger(server.Client().Transport)
	ch := Challenge{Realm: server.URL}
	if got, err := x.Token(t.Context(), ch, cfg, ""); err != nil || got != "anonymous-fixture" {
		t.Fatalf("anonymous pull failed: %v", err)
	}
	cfg.Scopes[0] = "repository:library/alpine:pull,push"
	if _, err := x.Token(t.Context(), ch, cfg, ""); !errors.Is(err, ErrTokenDenied) || exchanges.Load() != 1 {
		t.Fatal("anonymous write was exchanged")
	}
}
