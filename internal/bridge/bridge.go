// The bridge serves managed npm resources through capability-scoped forwarding, bounded streaming, and lifecycle cleanup; upstream credentials remain server-side and local capability tokens must never appear in diagnostics.
package bridge

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
)

var (
	ErrClosed           = errors.New("bridge is closed")
	ErrInvalidConfig    = errors.New("invalid bridge configuration")
	ErrMissingForwarder = errors.New("upstream forwarder is required")
)

// UpstreamForwarder sends a request that has passed local capability and
// authorization checks to the server-side implementation. Implementations own
// any upstream credential and must not expose it in responses or diagnostics.
type UpstreamForwarder interface {
	Forward(context.Context, string, *http.Request) (*http.Response, error)
}

// Authorizer returns true only for an explicit grant. A nil or denying
// authorizer is never treated as permission.
type Authorizer interface {
	Authorize(context.Context, string, resource.Resource, resource.Action) bool
}

// AuthorizeFunc adapts a function to Authorizer.
type AuthorizeFunc func(context.Context, string, resource.Resource, resource.Action) bool

func (f AuthorizeFunc) Authorize(ctx context.Context, provider string, res resource.Resource, action resource.Action) bool {
	return f != nil && f(ctx, provider, res, action)
}

// Config contains public routing metadata and local dependencies only. It must
// never contain an upstream PAT or other long-lived credential.
type Config struct {
	ProviderID string
	Scope      string
	TempDir    string
	Forwarder  UpstreamForwarder
	Authorizer Authorizer
}

// Stats is a content-free snapshot of bridge request counts.
type Stats struct {
	Requests  uint64
	Forwarded uint64
	Denied    uint64
}

// Bridge owns one loopback listener, one random local capability, and a
// temporary npmrc file. Close is idempotent and revokes all three resources.
type Bridge struct {
	provider  string
	scope     string
	listener  net.Listener
	server    *http.Server
	forward   UpstreamForwarder
	authorize Authorizer

	capMu sync.RWMutex
	cap   [32]byte

	npmrcPath string
	baseURL   string
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
	stats     struct {
		requests  atomic.Uint64
		forwarded atomic.Uint64
		denied    atomic.Uint64
	}
}

// New binds only an IPv4 loopback address on an ephemeral port, creates a
// one-shot 256-bit capability, and writes a private temporary npmrc file.
func New(cfg Config) (*Bridge, error) {
	if !validProvider(cfg.ProviderID) || !validScope(cfg.Scope) {
		return nil, ErrInvalidConfig
	}
	if cfg.Forwarder == nil {
		return nil, ErrMissingForwarder
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on loopback: %w", err)
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || !addr.IP.Equal(net.ParseIP("127.0.0.1")) {
		_ = listener.Close()
		return nil, ErrInvalidConfig
	}

	b := &Bridge{
		provider:  cfg.ProviderID,
		scope:     cfg.Scope,
		listener:  listener,
		forward:   cfg.Forwarder,
		authorize: cfg.Authorizer,
		baseURL:   "http://" + listener.Addr().String(),
		closed:    make(chan struct{}),
	}
	if _, err := rand.Read(b.cap[:]); err != nil {
		_ = listener.Close()
		clear(b.cap[:])
		return nil, fmt.Errorf("create local capability: %w", err)
	}
	if err := b.writeNPMRC(cfg.TempDir); err != nil {
		_ = listener.Close()
		clear(b.cap[:])
		return nil, err
	}

	b.server = &http.Server{Handler: b, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = b.server.Serve(listener)
	}()
	return b, nil
}

// RegistryURL is the base URL for this bridge (without the /p/provider prefix).
func (b *Bridge) RegistryURL() string { return b.baseURL }

// NPMConfigPath returns the temporary userconfig path for child processes.
func (b *Bridge) NPMConfigPath() string { return b.npmrcPath }

// CommandEnv returns a copy of env with NPM_CONFIG_USERCONFIG set to this
// bridge's temporary npmrc. The caller's environment is never mutated.
func (b *Bridge) CommandEnv(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		key, _, found := strings.Cut(entry, "=")
		if found && strings.EqualFold(key, "NPM_CONFIG_USERCONFIG") {
			continue
		}
		out = append(out, entry)
	}
	return append(out, "NPM_CONFIG_USERCONFIG="+b.npmrcPath)
}

// Stats returns request counters without exposing headers or capabilities.
func (b *Bridge) Stats() Stats {
	return Stats{
		Requests:  b.stats.requests.Load(),
		Forwarded: b.stats.forwarded.Load(),
		Denied:    b.stats.denied.Load(),
	}
}

// Close immediately closes the listener and active connections, invalidates the
// capability in memory, and removes the temporary npmrc file.
func (b *Bridge) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		close(b.closed)
		b.capMu.Lock()
		clear(b.cap[:])
		b.capMu.Unlock()
		if b.server != nil {
			_ = b.server.Close()
		} else if b.listener != nil {
			_ = b.listener.Close()
		}
		if b.npmrcPath != "" {
			if err := os.Remove(b.npmrcPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				b.closeErr = fmt.Errorf("remove temporary npmrc: %w", err)
			}
		}
	})
	return b.closeErr
}

// CloseOnSignals installs a scoped SIGINT/SIGTERM handler. Its returned
// function unregisters the handler and stops watching; callers should defer it.
func (b *Bridge) CloseOnSignals(ctx context.Context, signals ...os.Signal) func() {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(signals) == 0 {
		signals = []os.Signal{os.Interrupt, syscall.SIGTERM}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, signals...)
	return b.watchSignals(ctx, ch, func() { signal.Stop(ch) })
}

// WatchSignals closes the bridge when signals receives a non-nil value. The
// caller owns registration of signals; CloseOnSignals is the process-signal
// convenience wrapper.
func (b *Bridge) WatchSignals(ctx context.Context, signals <-chan os.Signal) func() {
	return b.watchSignals(ctx, signals, nil)
}

func (b *Bridge) watchSignals(ctx context.Context, signals <-chan os.Signal, cleanup func()) func() {
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			if cleanup != nil {
				cleanup()
			}
			close(done)
		})
	}
	go func() {
		select {
		case sig, ok := <-signals:
			if ok && sig != nil {
				_ = b.Close()
			}
		case <-ctx.Done():
		case <-done:
		case <-b.closed:
		}
		stop()
	}()
	return stop
}

func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.stats.requests.Add(1)
	select {
	case <-b.closed:
		http.Error(w, "bridge closed", http.StatusGone)
		return
	default:
	}
	if !isLoopbackPeer(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		b.stats.denied.Add(1)
		return
	}
	if !b.hasCapability(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		b.stats.denied.Add(1)
		return
	}
	prefix := "/p/" + b.provider
	if !strings.HasPrefix(r.URL.Path, prefix+"/") {
		http.NotFound(w, r)
		return
	}
	upstreamPath := strings.TrimPrefix(r.URL.Path, prefix)
	res, action, err := resource.Resolve("npm", r.Method, upstreamPath, r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid resource", http.StatusBadRequest)
		return
	}
	if !strings.HasPrefix(string(res), b.scope+"/") {
		b.stats.denied.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if b.authorize == nil || !b.authorize.Authorize(r.Context(), b.provider, res, action) {
		b.stats.denied.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	forwardReq := r.Clone(r.Context())
	forwardReq.URL = cloneURL(r.URL)
	forwardReq.URL.Path = upstreamPath
	forwardReq.URL.RawPath = stripRawPrefix(r.URL.RawPath, prefix)
	forwardReq.RequestURI = upstreamPath
	forwardReq.Header = r.Header.Clone()
	forwardReq.Header.Del("Authorization")
	forwardReq.Header.Del("Proxy-Authorization")
	b.stats.forwarded.Add(1)
	resp, err := b.forward.Forward(r.Context(), b.provider, forwardReq)
	if err != nil || resp == nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer func() {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()
	copyResponseHeaders(w.Header(), resp.Header)
	status := resp.StatusCode
	if status < 100 || status > 599 {
		status = http.StatusBadGateway
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead && resp.Body != nil {
		_, _ = io.Copy(w, resp.Body)
	}
}

func (b *Bridge) hasCapability(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return false
	}
	encoded := strings.TrimPrefix(values[0], "Bearer ")
	candidate, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		candidate = nil
	}
	var fixed [32]byte
	copy(fixed[:], candidate)
	b.capMu.RLock()
	select {
	case <-b.closed:
		b.capMu.RUnlock()
		clear(candidate)
		clear(fixed[:])
		return false
	default:
	}
	matched := subtle.ConstantTimeCompare(fixed[:], b.cap[:])
	b.capMu.RUnlock()
	matched &= subtle.ConstantTimeEq(int32(len(candidate)), int32(len(fixed)))
	clear(candidate)
	clear(fixed[:])
	return matched == 1
}

func (b *Bridge) writeNPMRC(dir string) error {
	file, err := os.CreateTemp(dir, "hufu-npmrc-*")
	if err != nil {
		return fmt.Errorf("create temporary npmrc: %w", err)
	}
	b.npmrcPath = file.Name()
	cleanup := func(cause error) error {
		_ = file.Close()
		_ = os.Remove(file.Name())
		b.npmrcPath = ""
		return cause
	}
	if err := secureNPMRC(file); err != nil {
		return cleanup(fmt.Errorf("secure temporary npmrc: %w", err))
	}
	capability := make([]byte, base64.RawURLEncoding.EncodedLen(len(b.cap)))
	base64.RawURLEncoding.Encode(capability, b.cap[:])
	defer clear(capability)
	port := b.listener.Addr().(*net.TCPAddr).Port
	prefix := fmt.Sprintf("%s:registry=http://127.0.0.1:%d/p/%s/\n//127.0.0.1:%d/p/%s/:_authToken=",
		b.scope, port, b.provider, port, b.provider)
	content := make([]byte, 0, len(prefix)+len(capability)+1)
	content = append(content, prefix...)
	content = append(content, capability...)
	content = append(content, '\n')
	defer clear(content)
	if _, err := file.Write(content); err != nil {
		return cleanup(fmt.Errorf("write temporary npmrc: %w", err))
	}
	if err := file.Sync(); err != nil {
		return cleanup(fmt.Errorf("sync temporary npmrc: %w", err))
	}
	if err := file.Close(); err != nil {
		return cleanup(fmt.Errorf("close temporary npmrc: %w", err))
	}
	b.npmrcPath = filepath.Clean(b.npmrcPath)
	return nil
}

func cloneURL(src *url.URL) *url.URL {
	copy := *src
	return &copy
}

func stripRawPrefix(rawPath, prefix string) string {
	if strings.HasPrefix(rawPath, prefix+"/") {
		return strings.TrimPrefix(rawPath, prefix)
	}
	return ""
}

func isLoopbackPeer(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validProvider(provider string) bool {
	if provider == "" || len(provider) > 128 {
		return false
	}
	for _, c := range provider {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return provider != "." && provider != ".."
}

func validScope(scope string) bool {
	if len(scope) < 2 || scope[0] != '@' || len(scope) > 215 {
		return false
	}
	name := scope[1:]
	if name == "" || name[0] == '.' || name[0] == '-' || strings.ToLower(name) != name {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func copyResponseHeaders(dst, src http.Header) {
	for key, values := range src {
		if isHopByHop(key) {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func isHopByHop(key string) bool {
	switch strings.ToLower(key) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}
