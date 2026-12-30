// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；仅接受服务端登记的 API
// 地址，禁止跟随重定向，禁止把 Authorization、响应体或底层网络错误写入错误/日志。
package githubapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	DefaultBaseURL  = "https://api.github.com"
	APIVersion      = "2026-03-10"
	MaxTokenTTL     = time.Hour
	requestTimeout  = 30 * time.Second
	maxResponseSize = 1 << 20
)

var (
	ErrInvalidConfig   = errors.New("githubapp: invalid client configuration (HTTPS required; HTTP allowed only for loopback tests)")
	ErrInvalidRequest  = errors.New("githubapp: positive installation/repository IDs and explicit contents read or write are required")
	ErrInvalidAuth     = errors.New("githubapp: nonempty authentication credential without whitespace is required")
	ErrInvalidTTL      = errors.New("githubapp: max TTL must be positive and requested TTL must not be negative")
	ErrTTLExceeded     = errors.New("githubapp: requested TTL exceeds policy max TTL or one hour")
	ErrInvalidResponse = errors.New("githubapp: invalid installation token response")
)

// ContentsPermission is an explicit allow choice; its zero value grants nothing.
type ContentsPermission string

const (
	ContentsRead  ContentsPermission = "read"
	ContentsWrite ContentsPermission = "write"
)

// TokenRequest always scopes a token to exactly one repository. TTL=0 selects
// min(maxTTL, MaxTokenTTL); a positive TTL over either limit is rejected before HTTP.
type TokenRequest struct {
	InstallationID int64
	RepositoryID   int64
	Contents       ContentsPermission
	TTL            time.Duration
}

// InstallationToken preserves the authentic upstream expiry separately from
// Hufu's local revocation deadline. A local deadline does not expire the token
// at GitHub: the caller MUST persist the encrypted token and schedule active
// revocation no later than LocalEnforcementWindow before releasing it to a helper.
// Token is deliberately excluded from incidental JSON serialization and fmt output.
type InstallationToken struct {
	Token                  string `json:"-"`
	ExpiresAt              time.Time
	LocalEnforcementWindow time.Time
}

func (t InstallationToken) String() string {
	return "githubapp.InstallationToken{Token:[REDACTED], ExpiresAt:" + t.ExpiresAt.Format(time.RFC3339) + ", LocalEnforcementWindow:" + t.LocalEnforcementWindow.Format(time.RFC3339) + "}"
}

func (t InstallationToken) GoString() string { return t.String() }

// RevokeResult lets the caller keep retryable failures in revoke_pending.
type RevokeResult string

const (
	RevokeSucceeded        RevokeResult = "succeeded"
	RevokePermanentFailure RevokeResult = "permanent_failure"
	RevokeRetryableFailure RevokeResult = "retryable_failure"
)

// APIError exposes only safe metadata. It deliberately neither wraps nor
// retains upstream bodies, request headers, URLs, or transport error strings.
type APIError struct {
	StatusCode int
	Retryable  bool
	Timeout    bool
}

func (e *APIError) Error() string {
	if e.StatusCode != 0 {
		return "githubapp: upstream HTTP status " + strconv.Itoa(e.StatusCode)
	}
	if e.Timeout {
		return "githubapp: upstream request timed out"
	}
	return "githubapp: upstream request failed"
}

// TokenResponseError means an invalid response contained a token. Cleanup was
// attempted independently of the original request context. If cleanup failed,
// PendingRevocationToken returns the secret handle for encrypted persistence and
// retry by the lifecycle layer. Its error/fmt/JSON representation is always safe.
type TokenResponseError struct {
	CleanupResult RevokeResult
	pendingToken  string
}

func (e TokenResponseError) Error() string                  { return ErrInvalidResponse.Error() }
func (e TokenResponseError) GoString() string               { return e.Error() }
func (e TokenResponseError) Unwrap() error                  { return ErrInvalidResponse }
func (e TokenResponseError) PendingRevocationToken() string { return e.pendingToken }

// Client is a server-side, fixed-origin GitHub App adapter. It has no storage,
// logging, timer worker, tunnel, or helper responsibilities. Use NewClient.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// NewClient accepts a trusted server-configured base URL (including an Enterprise
// /api/v3 prefix), never a URL from an untrusted helper request. Empty selects
// DefaultBaseURL. The supplied client is copied, with redirects disabled and its
// timeout capped at 30 seconds; it must have a credential-safe transport.
func NewClient(baseURL string, httpClient *http.Client) (*Client, error) {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Opaque != "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, ErrInvalidConfig
	}
	loopback := false
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		loopback = ip.IsLoopback()
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, ErrInvalidConfig
	}
	copyClient := http.Client{}
	if httpClient != nil {
		copyClient = *httpClient
	}
	if copyClient.Timeout <= 0 || copyClient.Timeout > requestTimeout {
		copyClient.Timeout = requestTimeout
	}
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{baseURL: strings.TrimRight(u.String(), "/"), httpClient: &copyClient}, nil
}

// CreateInstallationToken requests only repository_ids:[RepositoryID] and
// permissions.contents. GitHub has no custom TTL parameter. ExpiresAt is never
// falsified; short policy TTLs use LocalEnforcementWindow plus mandatory active
// revocation by the caller (see package documentation).
func (c *Client) CreateInstallationToken(ctx context.Context, appJWT string, req TokenRequest, maxTTL time.Duration) (InstallationToken, error) {
	var zero InstallationToken
	if c == nil || c.httpClient == nil || ctx == nil {
		return zero, ErrInvalidConfig
	}
	if req.InstallationID <= 0 || req.RepositoryID <= 0 || (req.Contents != ContentsRead && req.Contents != ContentsWrite) {
		return zero, ErrInvalidRequest
	}
	ttl, err := effectiveTTL(req.TTL, maxTTL)
	if err != nil {
		return zero, err
	}
	if !validCredential(appJWT) {
		return zero, ErrInvalidAuth
	}
	payload := struct {
		RepositoryIDs []int64 `json:"repository_ids"`
		Permissions   struct {
			Contents ContentsPermission `json:"contents"`
		} `json:"permissions"`
	}{RepositoryIDs: []int64{req.RepositoryID}}
	payload.Permissions.Contents = req.Contents
	encoded, err := json.Marshal(payload)
	if err != nil {
		return zero, ErrInvalidRequest
	}
	started := time.Now().UTC()
	path := "/app/installations/" + strconv.FormatInt(req.InstallationID, 10) + "/access_tokens"
	response, err := c.do(ctx, http.MethodPost, path, appJWT, strings.NewReader(string(encoded)))
	if err != nil {
		return zero, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		return zero, statusError(response)
	}
	var wire struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	limited := &io.LimitedReader{R: response.Body, N: maxResponseSize + 1}
	decoder := json.NewDecoder(limited)
	decodeErr := decoder.Decode(&wire)
	var extra any
	trailingErr := decoder.Decode(&extra)
	expiresAt, expiryErr := time.Parse(time.RFC3339, wire.ExpiresAt)
	now := time.Now().UTC()
	if decodeErr != nil || trailingErr != io.EOF || limited.N <= 0 || !validCredential(wire.Token) || expiryErr != nil || !expiresAt.After(now) || expiresAt.After(now.Add(MaxTokenTTL)) || !started.Add(ttl).After(now) {
		return zero, c.rejectResponse(wire.Token)
	}
	localWindow := started.Add(ttl)
	if expiresAt.Before(localWindow) {
		localWindow = expiresAt
	}
	return InstallationToken{Token: wire.Token, ExpiresAt: expiresAt, LocalEnforcementWindow: localWindow}, nil
}

// RevokeInstallationToken authenticates DELETE /installation/token using the
// installation token itself (never an App JWT). Only 204 is success. HTTP 5xx,
// 408, 429, explicitly rate-limited 403 responses and transport failures/timeouts/cancellation are retryable with a
// fresh context; other HTTP failures are permanent. No retries are hidden.
func (c *Client) RevokeInstallationToken(ctx context.Context, installationToken string) (RevokeResult, error) {
	if c == nil || c.httpClient == nil || ctx == nil {
		return RevokePermanentFailure, ErrInvalidConfig
	}
	if !validCredential(installationToken) {
		return RevokePermanentFailure, ErrInvalidAuth
	}
	response, err := c.do(ctx, http.MethodDelete, "/installation/token", installationToken, nil)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Retryable {
			return RevokeRetryableFailure, err
		}
		return RevokePermanentFailure, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return RevokeSucceeded, nil
	}
	apiErr := statusError(response)
	if apiErr.Retryable {
		return RevokeRetryableFailure, apiErr
	}
	return RevokePermanentFailure, apiErr
}

func effectiveTTL(requested, maximum time.Duration) (time.Duration, error) {
	if maximum <= 0 || requested < 0 {
		return 0, ErrInvalidTTL
	}
	if requested > maximum || requested > MaxTokenTTL {
		return 0, ErrTTLExceeded
	}
	if requested == 0 {
		return min(maximum, MaxTokenTTL), nil
	}
	return requested, nil
}

func validCredential(value string) bool {
	return value != "" && strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func statusError(response *http.Response) *APIError {
	status := response.StatusCode
	// GitHub uses 403 for both permission denials and rate limits. Only
	// explicit throttling metadata turns an otherwise permanent 403 into retry.
	throttled := status == http.StatusForbidden && (response.Header.Get("X-RateLimit-Remaining") == "0" || response.Header.Get("Retry-After") != "")
	return &APIError{StatusCode: status, Retryable: throttled || status >= 500 && status <= 599 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests}
}

func (c *Client) do(ctx context.Context, method, path, credential string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", APIVersion)
	req.Header.Set("Authorization", "Bearer "+credential)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := c.httpClient.Do(req)
	if err != nil {
		var netErr net.Error
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout()
		return nil, &APIError{Retryable: true, Timeout: timedOut}
	}
	return response, nil
}

func (c *Client) rejectResponse(credential string) error {
	if !validCredential(credential) {
		return ErrInvalidResponse
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := c.RevokeInstallationToken(ctx, credential)
	failure := &TokenResponseError{CleanupResult: result}
	if err != nil {
		failure.pendingToken = credential
	}
	return failure
}

// Compile-time fmt contracts protect common accidental structured logging.
var _ fmt.Stringer = InstallationToken{}
var _ fmt.GoStringer = InstallationToken{}
