// Package gitexec provides a bounded local Git HTTP bridge for genericgit.
//
// The bridge accepts only a short-lived local capability at loopback and keeps
// the upstream PAT entirely on the forwarding side. Git subprocesses are
// configured through a temporary GIT_CONFIG_GLOBAL file; the user's global
// gitconfig is never opened for writing.
package gitexec

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
)

const (
	defaultUpstreamTimeout = 10 * time.Minute
	bridgePrefix           = "/p/"
	streamBufferSize       = 32 * 1024
)

var (
	ErrInvalidConfig   = errors.New("gitexec: invalid bridge configuration")
	ErrUnauthenticated = errors.New("gitexec: local capability rejected")
	ErrDenied          = errors.New("gitexec: git action denied")
)

// Permissions is an explicit action allow-list. Pull and push are independent;
// enabling Pull never grants Push.
type Permissions struct {
	Pull bool
	Push bool
}

// AuditEvent is deliberately free of authentication headers and credentials.
// BytesIn/BytesOut are measured while the request/response streams flow.
type AuditEvent struct {
	At         time.Time       `json:"at"`
	Method     string          `json:"method"`
	Path       string          `json:"path"`
	Action     resource.Action `json:"action"`
	Allowed    bool            `json:"allowed"`
	StatusCode int             `json:"status_code"`
	BytesIn    int64           `json:"bytes_in"`
	BytesOut   int64           `json:"bytes_out"`
	Latency    time.Duration   `json:"-"`
	LatencyMS  float64         `json:"latency_ms"`
	Reason     string          `json:"reason"`
}

// AuditSink receives a redacted event after each request. Implementations must
// not retain request bodies or credentials.
type AuditSink func(AuditEvent)

// ForwarderConfig binds one local bridge to a server-side genericgit origin.
type ForwarderConfig struct {
	UpstreamURL        string
	Provider           string
	LocalCap           string
	UpstreamPAT        string
	UpstreamAuthScheme string
	Permissions        Permissions
	Audit              AuditSink
	UpstreamTimeout    time.Duration
}

// Forwarder is an HTTP loopback server. It is safe to update permissions while
// Git requests are in flight; each request observes one permission snapshot.
type Forwarder struct {
	config ForwarderConfig
	base   *url.URL
	cap    string
	ln     net.Listener
	server *http.Server
	client *http.Client
	mu     sync.RWMutex
	perms  Permissions
}

// NewForwarder starts an IPv4 loopback listener immediately. The returned
// LocalURL is suitable as the destination of a Git insteadOf rewrite.
func NewForwarder(config ForwarderConfig) (*Forwarder, error) {
	base, err := parseOrigin(config.UpstreamURL)
	if err != nil || strings.TrimSpace(config.Provider) == "" || strings.ContainsAny(config.Provider, "/\\\x00") {
		return nil, ErrInvalidConfig
	}
	if strings.ContainsAny(config.UpstreamPAT, "\r\n") || strings.ContainsAny(config.UpstreamAuthScheme, "\r\n") {
		return nil, ErrInvalidConfig
	}
	if config.UpstreamAuthScheme == "" {
		config.UpstreamAuthScheme = "Bearer"
	}
	if config.UpstreamTimeout <= 0 {
		config.UpstreamTimeout = defaultUpstreamTimeout
	}
	capability := strings.TrimSpace(config.LocalCap)
	if capability == "" {
		capability, err = randomCapability()
		if err != nil {
			return nil, err
		}
	}
	if len(capability) < 16 || strings.ContainsAny(capability, "\r\n:@/\\") {
		return nil, ErrInvalidConfig
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("gitexec: listen loopback: %w", err)
	}
	forwarder := &Forwarder{
		config: config,
		base:   base,
		cap:    capability,
		ln:     listener,
		perms:  config.Permissions,
	}
	forwarder.client = &http.Client{
		Timeout: config.UpstreamTimeout,
		// A registered origin must never redirect the bridge to another target.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	forwarder.server = &http.Server{Handler: forwarder}
	go func() { _ = forwarder.server.Serve(listener) }()
	return forwarder, nil
}

// LocalURL returns the loopback path prefix including provider namespace.
func (f *Forwarder) LocalURL() string {
	if f == nil || f.ln == nil {
		return ""
	}
	return "http://" + f.ln.Addr().String() + bridgePrefix + f.config.Provider + "/"
}

// Addr returns the listener's host:port for diagnostics and lifecycle checks.
func (f *Forwarder) Addr() string {
	if f == nil || f.ln == nil {
		return ""
	}
	return f.ln.Addr().String()
}

// LocalCap returns the one-time local capability, never the upstream PAT.
func (f *Forwarder) LocalCap() string {
	if f == nil {
		return ""
	}
	return f.cap
}

// SetPermissions changes the explicit pull/push action allow-list.
func (f *Forwarder) SetPermissions(permissions Permissions) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.perms = permissions
	f.mu.Unlock()
}

func (f *Forwarder) permissions() Permissions {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.perms
}

// Close closes the listening socket and waits for active requests to return.
func (f *Forwarder) Close() error {
	if f == nil || f.server == nil {
		return nil
	}
	return f.server.Close()
}

// ServeHTTP is the loopback-to-fixed-origin streaming handler.
func (f *Forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	var inCount countingReader
	var outCount int64
	action := resource.Action("")
	status := http.StatusBadRequest
	reason := "INVALID_RESOURCE"
	allowed := false
	defer func() {
		if f.config.Audit != nil {
			latency := time.Since(started)
			f.config.Audit(AuditEvent{At: started.UTC(), Method: r.Method, Path: r.URL.Path, Action: action, Allowed: allowed, StatusCode: status, BytesIn: inCount.n, BytesOut: outCount, Latency: latency, LatencyMS: float64(latency) / float64(time.Millisecond), Reason: reason})
		}
	}()

	route, ok := f.route(r.URL.Path)
	if !ok {
		http.NotFound(w, nil)
		status, reason = http.StatusNotFound, "INVALID_LOCAL_ROUTE"
		return
	}
	_, action, err := resource.Resolve("genericgit", r.Method, route, r.URL.RawQuery)
	if err != nil {
		writeDeny(w, http.StatusBadRequest, "INVALID_RESOURCE")
		return
	}
	if !f.validCapability(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="hufu-local"`)
		writeDeny(w, http.StatusUnauthorized, "UNAUTHENTICATED")
		status, reason = http.StatusUnauthorized, "UNAUTHENTICATED"
		return
	}
	perms := f.permissions()
	if action == resource.GitPull {
		allowed = perms.Pull
	} else if action == resource.GitPush {
		allowed = perms.Push
	}
	if !allowed {
		writeDeny(w, http.StatusForbidden, "DENY")
		status, reason = http.StatusForbidden, "DENY"
		return
	}

	target := *f.base
	target.Path = joinURLPath(f.base.Path, route)
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery
	var body io.Reader
	if r.Body != nil && r.Body != http.NoBody {
		inCount.reader = r.Body
		body = &inCount
	}
	request, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), body)
	if err != nil {
		writeDeny(w, http.StatusBadGateway, "UPSTREAM_ERROR")
		status, reason = http.StatusBadGateway, "UPSTREAM_ERROR"
		return
	}
	request.ContentLength = r.ContentLength
	for key, values := range r.Header {
		if strings.EqualFold(key, "Authorization") || strings.EqualFold(key, "Proxy-Authorization") || strings.EqualFold(key, "Cookie") || strings.EqualFold(key, "X-Hufu-Local-Cap") {
			continue
		}
		for _, value := range values {
			request.Header.Add(key, value)
		}
	}
	if f.config.UpstreamPAT != "" {
		request.Header.Set("Authorization", f.config.UpstreamAuthScheme+" "+f.config.UpstreamPAT)
	}
	response, err := f.client.Do(request)
	if err != nil {
		writeDeny(w, http.StatusBadGateway, "UPSTREAM_ERROR")
		status, reason = http.StatusBadGateway, "UPSTREAM_ERROR"
		return
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		writeDeny(w, http.StatusBadGateway, "UPSTREAM_REDIRECT")
		status, reason = http.StatusBadGateway, "UPSTREAM_REDIRECT"
		return
	}
	status = response.StatusCode
	reason = "ALLOW"
	for key, values := range response.Header {
		if strings.EqualFold(key, "Set-Cookie") || strings.EqualFold(key, "WWW-Authenticate") {
			continue
		}
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	buffer := make([]byte, streamBufferSize)
	written, copyErr := io.CopyBuffer(countingWriter{writer: w, count: &outCount}, response.Body, buffer)
	outCount = written
	if copyErr != nil {
		status, reason = http.StatusBadGateway, "UPSTREAM_STREAM_ERROR"
	}
}

func (f *Forwarder) route(requestPath string) (string, bool) {
	prefix := bridgePrefix + f.config.Provider + "/"
	if !strings.HasPrefix(requestPath, prefix) {
		return "", false
	}
	route := "/" + strings.TrimPrefix(requestPath, prefix)
	if route == "/" || strings.Contains(route, "\\") || strings.Contains(route, "\x00") {
		return "", false
	}
	return route, true
}

func (f *Forwarder) validCapability(r *http.Request) bool {
	candidate := ""
	if username, password, ok := r.BasicAuth(); ok && username == "hufu" {
		candidate = password
	}
	if candidate == "" {
		candidate = r.Header.Get("X-Hufu-Local-Cap")
	}
	if candidate == "" || len(candidate) != len(f.cap) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(f.cap)) == 1
}

func writeDeny(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, reason+"\n")
}

func parseOrigin(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, ErrInvalidConfig
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, ErrInvalidConfig
	}
	return parsed, nil
}

func joinURLPath(base, route string) string {
	left := strings.TrimRight(base, "/")
	return left + "/" + strings.TrimLeft(route, "/")
}

func randomCapability() (string, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", errors.New("gitexec: generate local capability failed")
	}
	return hex.EncodeToString(raw[:]), nil
}

type countingReader struct {
	reader io.Reader
	n      int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.n += int64(n)
	return n, err
}

type countingWriter struct {
	writer io.Writer
	count  *int64
}

func (w countingWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	*w.count += int64(n)
	return n, err
}
