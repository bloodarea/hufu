// Package oauth2git adapts OAuth2-based Git platforms (GitLab, Gitee, Gitea,
// Forgejo and similar) to the same server-side proxy the PAT driver uses.
//
// The long-lived material is a refresh token, which never leaves the server.
// Each proxied request asks this package for a short-lived access token, and the
// user never sees either value: the client only ever holds a loopback
// capability. Unlike GitHub App, there is no per-repository short ticket - the
// platform issues account-scoped tokens - so this driver is a proxy driver, not
// a short-token driver, and it must never be described as one.
//
// 注意事项：遵循 AGENTS.md > .agents/skills/ > 文件头注释；refresh token 与
// access token 都不得下发客户端、不得写入日志或审计；刷新结果必须带到期时间。
package oauth2git

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Errors stay distinguishable so the runtime can map them to a client-visible
// reason without ever leaking the platform's response body.
var (
	ErrInvalidConfig = errors.New("oauth2git: invalid configuration")
	ErrRefreshFailed = errors.New("oauth2git: token refresh failed")
	ErrRefreshDenied = errors.New("oauth2git: refresh token rejected")
	ErrNoAccessToken = errors.New("oauth2git: no access token")
)

// Token is a short-lived access token. Value is sensitive: it must not be logged,
// persisted to the client, or included in an error message.
type Token struct {
	RotatedRefresh string `json:"-"`
	Value          string
	ExpiresAt      time.Time
	Scope          string
}

// Valid reports whether the token is usable at the given instant. A zero
// ExpiresAt means the platform did not state one; callers then treat the token
// as valid only for this request and refresh on the next.
func (t Token) Valid(now time.Time) bool {
	return t.Value != "" && (t.ExpiresAt.IsZero() || now.Before(t.ExpiresAt))
}

// Config is the server-side description of one platform. Every field comes from
// admin-managed provider metadata, never from a client request.
type Config struct {
	// TokenURL is the platform's OAuth2 token endpoint, for example
	// https://gitlab.com/oauth/token.
	TokenURL string
	// ClientID identifies the OAuth application.
	ClientID string
	// ClientSecret authenticates the application itself; empty for public
	// clients that rely on PKCE. It is a credential and is never logged.
	ClientSecret string
	// Scopes requested when refreshing, joined with spaces when sent.
	Scopes []string
	// AuthScheme is the header scheme the platform expects for API calls,
	// either "Bearer" or "Basic". Empty defaults to Bearer.
	AuthScheme string
	// Username is used only with the Basic scheme, where Git platforms expect
	// the account name alongside the token.
	Username string
}

// Validate rejects configurations that cannot produce a safe refresh.
func (c Config) Validate() error {
	u, err := url.Parse(c.TokenURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return ErrInvalidConfig
	}
	if c.ClientID == "" || len(c.ClientID) > 512 {
		return ErrInvalidConfig
	}
	if len(c.ClientSecret) > 4096 || len(c.Username) > 512 {
		return ErrInvalidConfig
	}
	for _, s := range c.Scopes {
		if s == "" || strings.ContainsAny(s, " \r\n") || len(s) > 128 {
			return ErrInvalidConfig
		}
	}
	switch c.AuthScheme {
	case "", "Bearer", "Basic":
	default:
		return ErrInvalidConfig
	}
	if c.AuthScheme == "Basic" && strings.ContainsAny(c.Username, ":\r\n") {
		return ErrInvalidConfig
	}
	return nil
}

// Refresher obtains access tokens for one provider. It caches the current token
// in memory only, so a restart simply refreshes again, and it never writes the
// token anywhere durable.
type Refresher struct {
	config Config
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	current Token
	// lastErr keeps the most recent failure so a repeated request does not
	// hammer the platform when the refresh token has been revoked.
	lastErr error
}

// NewRefresher validates the configuration and copies the supplied client with
// redirects disabled; the caller keeps ownership of the transport.
func NewRefresher(config Config, client *http.Client) (*Refresher, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copied.Timeout == 0 || copied.Timeout > 30*time.Second {
		copied.Timeout = 30 * time.Second
	}
	return &Refresher{config: config, client: &copied, now: time.Now}, nil
}

// NewUnsafeRefresher builds a refresher without the https requirement. It exists
// only so tests can target a loopback httptest server; production code must use
// NewRefresher, which refuses a non-TLS token endpoint.
func NewUnsafeRefresher(config Config, client *http.Client) *Refresher {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copied.Timeout == 0 || copied.Timeout > 30*time.Second {
		copied.Timeout = 30 * time.Second
	}
	return &Refresher{config: config, client: &copied, now: time.Now}
}

// SetClock overrides the clock for tests.
func (r *Refresher) SetClock(now func() time.Time) {
	if now != nil {
		r.now = now
	}
}

// AccessToken returns a currently valid token, refreshing when the cached one has
// expired. The refresh token is supplied by the caller (decrypted from the
// providers row) and never stored on the Refresher.
func (r *Refresher) AccessToken(ctx context.Context, refreshToken string) (Token, error) {
	if refreshToken == "" {
		return Token{}, ErrNoAccessToken
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current.Valid(r.now()) {
		return r.current, nil
	}
	if r.lastErr != nil {
		// A denied refresh token will not become valid by retrying; surface it
		// unchanged until the admin rotates the credential.
		if errors.Is(r.lastErr, ErrRefreshDenied) {
			return Token{}, r.lastErr
		}
	}
	token, err := r.refresh(ctx, refreshToken)
	if err != nil {
		r.lastErr = err
		r.current = Token{}
		return Token{}, err
	}
	r.lastErr = nil
	r.current = token
	r.current.RotatedRefresh = "" // Returned only once; never retain the long-lived credential in the cache.
	return token, nil
}

// Invalidate drops the cached token, for example after the upstream answered 401.
func (r *Refresher) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current = Token{}
}

// Authorization builds the upstream Authorization header value. The caller must
// treat the result as sensitive.
func (r *Refresher) Authorization(token Token) string {
	// Basic has to carry the username even when the platform ignores it; GitLab
	// and Gitea both accept oauth2 as the account for token authentication.
	username := r.config.Username
	if username == "" {
		username = "oauth2"
	}
	switch r.config.AuthScheme {
	case "Basic":
		return "Basic " + base64Encode(username+":"+token.Value)
	default:
		return "Bearer " + token.Value
	}
}

// refresh performs the OAuth2 refresh_token grant.
func (r *Refresher) refresh(ctx context.Context, refreshToken string) (Token, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", r.config.ClientID)
	if r.config.ClientSecret != "" {
		form.Set("client_secret", r.config.ClientSecret)
	}
	if len(r.config.Scopes) > 0 {
		form.Set("scope", strings.Join(r.config.Scopes, " "))
	}
	return r.postGrant(ctx, form)
}

// ExchangeCode redeems an authorization code only at the configured endpoint.
func (r *Refresher) ExchangeCode(ctx context.Context, code, redirectURI, verifier string) (string, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {r.config.ClientID}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	if r.config.ClientSecret != "" {
		form.Set("client_secret", r.config.ClientSecret)
	}
	token, err := r.postGrant(ctx, form)
	return token.RotatedRefresh, err
}

// IsBitbucketCloud identifies the exact OAuth endpoint documented by Atlassian.
// Do not choose vendor-specific authentication for a lookalike or custom host.
func IsBitbucketCloud(raw string) bool {
	return raw == "https://bitbucket.org/site/oauth2/access_token"
}

func (r *Refresher) postGrant(ctx context.Context, form url.Values) (Token, error) {
	bitbucket := IsBitbucketCloud(r.config.TokenURL)
	if bitbucket {
		if r.config.ClientSecret == "" {
			return Token{}, ErrInvalidConfig
		}
		form.Del("client_id")
		form.Del("client_secret")
		// Bitbucket scopes are configured on the consumer, not on refresh.
		if form.Get("grant_type") == "refresh_token" {
			form.Del("scope")
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.config.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Token{}, ErrInvalidConfig
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if bitbucket {
		req.SetBasicAuth(r.config.ClientID, r.config.ClientSecret)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("%w: transport", ErrRefreshFailed)
	}
	defer resp.Body.Close()
	// Read a bounded body: a platform error page must not become a memory sink,
	// and the body may contain part of a token, so it is never propagated.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Token{}, fmt.Errorf("%w: body", ErrRefreshFailed)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest {
		// invalid_grant and similar: the refresh token is dead until rotation.
		return Token{}, ErrRefreshDenied
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Token{}, fmt.Errorf("%w: status %d", ErrRefreshFailed, resp.StatusCode)
	}
	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		Scope        string `json:"scope"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Token{}, fmt.Errorf("%w: decode", ErrRefreshFailed)
	}
	clear(body)
	if payload.AccessToken == "" {
		return Token{}, ErrNoAccessToken
	}
	token := Token{Value: payload.AccessToken, RotatedRefresh: payload.RefreshToken, Scope: payload.Scope}
	if payload.ExpiresIn > 0 {
		token.ExpiresAt = r.now().Add(time.Duration(payload.ExpiresIn) * time.Second)
	}
	return token, nil
}

// Fingerprint returns a stable, non-reversible identifier for a token, suitable
// for audit correlation. It never returns any part of the token itself.
func Fingerprint(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	// Eight hex characters is enough to correlate one issued token across logs
	// while remaining useless for reconstruction.
	return fmt.Sprintf("%x", sum[:4])
}

func base64Encode(raw string) string {
	return base64.StdEncoding.EncodeToString([]byte(raw))
}
