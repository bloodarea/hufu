// OCI token exchange turns a registry PAT into a short-lived bearer JWT via the
// registry's own token service. Docker Hub and GHCR both reject Basic authorization
// on the distribution API and answer with a Bearer challenge instead, so the PAT
// alone is not usable as a request credential.
//
// The service never logs the PAT, the challenge, or the issued token.
package ocitoken

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Sentinel failures. A denial is permanent for the presented credential and must
// not be retried; a transport failure may be retried by a later request.
var (
	ErrChallenge      = errors.New("ocitoken: unusable bearer challenge")
	ErrTokenDenied    = errors.New("ocitoken: token service refused the credential")
	ErrTokenMalformed = errors.New("ocitoken: token service returned an unusable response")
)

// MaxTokenResponse bounds a token response. A token service answers with a small
// JSON object; a larger body is treated as malformed rather than read to memory.
const MaxTokenResponse = 256 << 10

// defaultTTL applies when a token service omits both expires_in and issued_at.
// A registry may still reject the token earlier; this bound only stops the
// client from caching a token forever.
const defaultTTL = 60 * time.Second

// Challenge is one parsed `WWW-Authenticate: Bearer` header. Only the realm and
// service are trusted for the request; scope is always rebuilt from the
// authorized resource so a registry cannot widen what the client may reach.
type Challenge struct {
	Realm   string
	Service string
}

// ParseChallenge extracts a bearer challenge from response headers. A Basic
// challenge, a missing realm, or any non-HTTPS realm is refused: the realm is a
// server-chosen URL and must never carry the PAT over cleartext.
func ParseChallenge(header http.Header) (Challenge, error) {
	for _, value := range header.Values("Www-Authenticate") {
		scheme, rest, ok := strings.Cut(strings.TrimSpace(value), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			continue
		}
		params := parseAuthParams(rest)
		realm := params["realm"]
		if realm == "" {
			return Challenge{}, ErrChallenge
		}
		parsed, err := url.Parse(realm)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return Challenge{}, ErrChallenge
		}
		if parsed.RawQuery != "" || parsed.Fragment != "" {
			return Challenge{}, ErrChallenge
		}
		return Challenge{Realm: parsed.String(), Service: params["service"]}, nil
	}
	return Challenge{}, ErrChallenge
}

// parseAuthParams reads the comma-separated key="value" pairs of a challenge.
// Only the three keys this client needs are retained; everything else is dropped
// rather than forwarded to the token service.
func parseAuthParams(raw string) map[string]string {
	params := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		switch key {
		case "realm", "service", "scope":
		default:
			continue
		}
		params[key] = strings.Trim(strings.TrimSpace(value), `"`)
	}
	return params
}

// Config describes one registry's token endpoint. Username may be empty for
// registries that accept the token alone as the Basic password.
type Config struct {
	// Username is the account name the PAT belongs to.
	Username      string
	AnonymousPull bool
	// Scopes are the exact resource scopes this client may request. They are
	// derived from the authorized resource, never echoed from the challenge.
	Scopes []string
	// RegistryHost is the host of the configured registry base URL. A challenge
	// may only name this host or one of AllowedTokenHosts.
	RegistryHost string
	// AllowedTokenHosts are the extra hosts an operator has approved for this
	// registry's token service, e.g. auth.docker.io for registry-1.docker.io.
	// They are explicit because a challenge is server-chosen input: without this
	// list a hostile registry could point the realm at any HTTPS host and
	// collect the PAT.
	AllowedTokenHosts []string
}

// RealmAllowed reports whether a challenged realm may receive the credential.
// Only an exact host:port match is accepted — no suffix or registrable-domain
// approximation, because those admit lookalikes such as evil.co.uk under a
// co.uk guess. The realm must already have parsed as HTTPS.
func RealmAllowed(ch Challenge, cfg Config) bool {
	parsed, err := url.Parse(ch.Realm)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	// Compare host:port exactly. A self-hosted registry legitimately serves its
	// token endpoint on a non-default port, so dropping the port would both
	// break those deployments and merge distinct services on one host.
	authority := strings.ToLower(normalizeAuthority(parsed.Host))
	if authority == "" {
		return false
	}
	if authority == strings.ToLower(normalizeAuthority(cfg.RegistryHost)) {
		return true
	}
	for _, approved := range cfg.AllowedTokenHosts {
		if authority == strings.ToLower(normalizeAuthority(approved)) {
			return true
		}
	}
	return false
}

// normalizeAuthority drops the default HTTPS port so `host:443` and `host`
// compare equal, and strips a trailing dot from the host name.
func normalizeAuthority(authority string) string {
	authority = strings.TrimSpace(authority)
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		// No port present.
		return strings.TrimSuffix(authority, ".")
	}
	host = strings.TrimSuffix(host, ".")
	if port == "443" {
		return host
	}
	return net.JoinHostPort(host, port)
}

// Exchanger caches bearer tokens per (realm, service, sorted scope) so a burst of
// pulls performs one exchange. The cache is in-process only and never persisted.
type Exchanger struct {
	transport http.RoundTripper

	mu      sync.Mutex
	entries map[string]cacheEntry
}

type cacheEntry struct {
	token  string
	expiry time.Time
	perm   bool // a denial is cached too, so a bad PAT is not retried per request
}

// NewExchanger builds an exchanger over the given transport. A nil transport uses
// a bounded standalone client so a caller cannot accidentally reuse a transport
// that follows redirects with the PAT attached.
func NewExchanger(transport http.RoundTripper) *Exchanger {
	if transport == nil {
		transport = &http.Transport{
			Proxy:                 nil,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
		}
	}
	return &Exchanger{transport: transport, entries: map[string]cacheEntry{}}
}

// Token returns a bearer token for the challenge, exchanging the presented PAT
// when no unexpired cached token exists. token is the PAT and is only ever sent
// to the challenge realm, over HTTPS, in a Basic header.
func anonymousPullScope(cfg Config) bool {
	if !cfg.AnonymousPull || len(cfg.Scopes) != 1 {
		return false
	}
	parts := strings.Split(cfg.Scopes[0], ":")
	return len(parts) == 3 && parts[0] == "repository" && parts[1] != "" && !strings.ContainsAny(parts[1], " ,\t\r\n") && parts[2] == "pull"
}

func (e *Exchanger) Token(ctx context.Context, ch Challenge, cfg Config, token string) (string, error) {
	if len(cfg.Scopes) == 0 || token == "" && !anonymousPullScope(cfg) {
		return "", ErrTokenDenied
	}
	if !RealmAllowed(ch, cfg) {
		return "", ErrChallenge
	}
	scope := strings.Join(cfg.Scopes, " ")
	key := cacheKey(ch, cfg, token)

	e.mu.Lock()
	if entry, ok := e.entries[key]; ok {
		if entry.perm {
			e.mu.Unlock()
			return "", ErrTokenDenied
		}
		if time.Now().Before(entry.expiry) {
			e.mu.Unlock()
			return entry.token, nil
		}
		delete(e.entries, key)
	}
	e.mu.Unlock()

	request, err := buildTokenRequest(ctx, ch, scope)
	if err != nil {
		return "", err
	}
	if token != "" {
		request.SetBasicAuth(cfg.Username, token)
	}

	response, err := e.do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest:
		e.store(key, cacheEntry{perm: true})
		return "", ErrTokenDenied
	default:
		return "", fmt.Errorf("ocitoken: token service returned %d", response.StatusCode)
	}

	issued, expiry, err := decodeTokenResponse(response.Body)
	if err != nil {
		return "", err
	}
	e.store(key, cacheEntry{token: issued, expiry: expiry})
	return issued, nil
}

// Invalidate drops a cached token so the next request exchanges again. Called
// when the registry rejects a token the cache believed was still valid.
func (e *Exchanger) Invalidate(ch Challenge, cfg Config, token string) {
	if len(cfg.Scopes) == 0 {
		return
	}
	key := cacheKey(ch, cfg, token)
	e.mu.Lock()
	delete(e.entries, key)
	e.mu.Unlock()
}

func (e *Exchanger) store(key string, entry cacheEntry) {
	e.mu.Lock()
	e.entries[key] = entry
	e.mu.Unlock()
}

// do performs one exchange without following redirects. A token service that
// redirects is refused: following it would resend the Basic header to a host the
// challenge did not name.
func (e *Exchanger) do(request *http.Request) (*http.Response, error) {
	client := &http.Client{
		Transport: e.transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 20 * time.Second,
	}
	return client.Do(request)
}

func buildTokenRequest(ctx context.Context, ch Challenge, scope string) (*http.Request, error) {
	parsed, err := url.Parse(ch.Realm)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, ErrChallenge
	}
	query := parsed.Query()
	if ch.Service != "" {
		query.Set("service", ch.Service)
	}
	if scope != "" {
		query.Set("scope", scope)
	}
	parsed.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, ErrChallenge
	}
	request.Header.Set("Accept", "application/json")
	return request, nil
}

// tokenResponse covers both Docker Hub (`token`) and the OCI spec's optional
// `access_token`, plus expires_in and issued_at when present.
type tokenResponse struct {
	Token       string `json:"token"`
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	IssuedAt    string `json:"issued_at"`
}

func decodeTokenResponse(body io.Reader) (string, time.Time, error) {
	limited := io.LimitReader(body, MaxTokenResponse)
	decoder := json.NewDecoder(limited)
	var payload tokenResponse
	if err := decoder.Decode(&payload); err != nil {
		return "", time.Time{}, ErrTokenMalformed
	}
	issued := payload.Token
	if issued == "" {
		issued = payload.AccessToken
	}
	if issued == "" || len(issued) > 16<<10 {
		return "", time.Time{}, ErrTokenMalformed
	}
	// A trailing value means the body is not the single object expected.
	if decoder.More() {
		return "", time.Time{}, ErrTokenMalformed
	}

	expiry := time.Now().Add(defaultTTL)
	if payload.ExpiresIn > 0 && payload.ExpiresIn <= 86400 {
		expiry = time.Now().Add(time.Duration(payload.ExpiresIn) * time.Second)
	} else if when, err := time.Parse(time.RFC3339, payload.IssuedAt); err == nil && payload.ExpiresIn > 0 {
		expiry = when.Add(time.Duration(payload.ExpiresIn) * time.Second)
	}
	// Refresh early so a token never expires mid-stream.
	if payload.ExpiresIn > 0 {
		expiry = expiry.Add(-5 * time.Second)
	}
	return issued, expiry, nil
}

// Encode each component separately; only the digest is retained as a map key.
func cacheKey(ch Challenge, cfg Config, credential string) string {
	h := sha256.New()
	for _, v := range append([]string{ch.Realm, ch.Service, cfg.RegistryHost, cfg.Username, credential}, cfg.Scopes...) {
		fmt.Fprintf(h, "%d:", len(v))
		io.WriteString(h, v)
	}
	return string(h.Sum(nil))
}
