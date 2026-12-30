// The bridge serves managed npm resources through capability-scoped forwarding, bounded streaming, and lifecycle cleanup; upstream credentials remain server-side and local capability tokens must never appear in diagnostics.
package bridge

import (
	"context"
	"crypto/rand"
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
	// ListenAddress is optional and must be an explicit 127.0.0.1:port.
	ListenAddress string
	Scope         string
	TempDir       string
	Forwarder     UpstreamForwarder
	Authorizer    Authorizer
	// Driver selects the registry ecosystem. npm gets a temporary npmrc that
	// rewrites its registry; other drivers address the bridge directly and are
	// told apart by their own path grammar, so an empty value keeps npm.
	Driver string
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
	driver    string
	scope     string
	listener  net.Listener
	server    *http.Server
	forward   UpstreamForwarder
	authorize Authorizer

	capMu sync.RWMutex
	cap   [32]byte

	npmrcPath       string
	cargoHome       string
	cargoConfigPath string
	ociConfigDir    string
	baseURL         string
	closed          chan struct{}
	closeOnce       sync.Once
	closeErr        error
	stats           struct {
		requests  atomic.Uint64
		forwarded atomic.Uint64
		denied    atomic.Uint64
	}
}

// New binds only an IPv4 loopback address (ephemeral by default), creates a
// one-shot 256-bit capability, and writes a private temporary npmrc file.
func New(cfg Config) (*Bridge, error) {
	if !validProvider(cfg.ProviderID) {
		return nil, ErrInvalidConfig
	}
	driver := cfg.Driver
	if driver == "" {
		driver = "npm"
	}
	if !validDriver(driver) {
		return nil, ErrInvalidConfig
	}
	// Only npm needs a managed scope: its bridge intercepts a package scope and
	// writes a temporary npmrc. Other ecosystems address the bridge directly.
	if driver == "npm" && !validScope(cfg.Scope) {
		return nil, ErrInvalidConfig
	}
	if cfg.Forwarder == nil {
		return nil, ErrMissingForwarder
	}
	address := cfg.ListenAddress
	if address == "" {
		address = "127.0.0.1:0"
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "" {
		return nil, ErrInvalidConfig
	}
	for _, digit := range port {
		if digit < '0' || digit > '9' {
			return nil, ErrInvalidConfig
		}
	}
	listener, err := net.Listen("tcp4", address)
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
		driver:    driver,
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
	if driver == "npm" {
		if err := b.writeNPMRC(cfg.TempDir); err != nil {
			_ = listener.Close()
			clear(b.cap[:])
			return nil, err
		}
	}
	if driver == "cargo" {
		if err := b.writeCargoConfig(cfg.TempDir); err != nil {
			_ = listener.Close()
			clear(b.cap[:])
			return nil, err
		}
	}
	if driver == "oci" {
		if err := b.writeOCIConfig(cfg.TempDir); err != nil {
			_ = listener.Close()
			clear(b.cap[:])
			return nil, err
		}
	}

	b.server = &http.Server{Handler: b, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = b.server.Serve(listener)
	}()
	return b, nil
}

// RegistryURL is the base URL for this bridge (without the /p/provider prefix).
func (b *Bridge) RegistryURL() string { return b.baseURL }

// ProviderID is the managed provider this bridge forwards to.
func (b *Bridge) ProviderID() string { return b.provider }

// Driver is the registry ecosystem this bridge speaks.
func (b *Bridge) Driver() string { return b.driver }

// urlCapability extracts a capability carried in the request path as
// /c/<capability>/p/<provider>/... — a path segment, not a password, so it never
// appears in a proxy's userinfo or in a client's credential store. Only drivers
// whose native client cannot send a header use this channel.
func (b *Bridge) urlCapability(r *http.Request) string {
	const marker = "/c/"
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, marker) {
		return ""
	}
	rest := path[len(marker):]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return ""
	}
	return rest[:slash]
}

// EndpointURL is the base a native client should address, e.g.
// http://127.0.0.1:<port>/p/<provider>/v2 for OCI. It carries no capability.
func (b *Bridge) EndpointURL(suffix string) string {
	return b.baseURL + "/p/" + b.provider + suffix
}

// ClientURL is the address a header-less client should use: it embeds the
// capability as a path segment so pip or an OCI tool can authenticate without a
// credential file.
func (b *Bridge) ClientURL(suffix string) string {
	return b.baseURL + b.CapabilitySegment() + "/p/" + b.provider + suffix
}

// NPMConfigPath returns the temporary userconfig path for child processes.
func (b *Bridge) NPMConfigPath() string { return b.npmrcPath }

// CommandEnv configures only the managed npm child process. Do not persist
// registry URLs containing this invocation's ephemeral loopback port in new
// lockfiles. npm still records package versions and integrity; an explicit
// environment value or npm command-line option can override this default.
func (b *Bridge) CommandEnv(env []string) []string {
	const omitRegistryResolved = "NPM_CONFIG_OMIT_LOCKFILE_REGISTRY_RESOLVED"
	out := make([]string, 0, len(env)+2)
	overridden := false
	for _, entry := range env {
		key, _, found := strings.Cut(entry, "=")
		if found && strings.EqualFold(key, omitRegistryResolved) {
			overridden = true
		}
		if found && strings.EqualFold(key, "NPM_CONFIG_USERCONFIG") {
			continue
		}
		out = append(out, entry)
	}
	if !overridden {
		out = append(out, omitRegistryResolved+"=true")
	}
	return append(out, "NPM_CONFIG_USERCONFIG="+b.npmrcPath)
}

// CargoConfigPath returns the temporary Cargo config that names this bridge as
// the replacement registry for crates-io. Empty when the bridge is not cargo.
func (b *Bridge) CargoConfigPath() string { return b.cargoConfigPath }

// CargoEnv returns a copy of env with CARGO_HOME pointed at a private directory
// holding only this bridge's config, leaving the caller's Cargo settings alone.
func (b *Bridge) CargoEnv(env []string) []string {
	if b.cargoConfigPath == "" {
		return env
	}
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		key, _, found := strings.Cut(entry, "=")
		if found && (strings.EqualFold(key, "CARGO_HOME") || strings.EqualFold(key, "CARGO_REGISTRIES_HUFU_INDEX") || strings.EqualFold(key, "CARGO_REGISTRIES_HUFU_TOKEN") || strings.EqualFold(key, "CARGO_REGISTRIES_HUFU_CREDENTIAL_PROVIDER")) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, "CARGO_HOME="+b.cargoHome, "CARGO_REGISTRIES_HUFU_TOKEN="+strings.TrimPrefix(b.CapabilitySegment(), "/c/"))
}

// writeCargoConfig creates a private CARGO_HOME whose config.toml replaces
// crates-io with this loopback bridge. The replace-with form is used so an
// existing Cargo.lock keeps resolving to the same registry name.
func (b *Bridge) writeCargoConfig(dir string) error {
	if dir == "" {
		dir = os.TempDir()
	}
	home, err := os.MkdirTemp(dir, "hufu-cargo-")
	if err != nil {
		return fmt.Errorf("create temporary cargo home: %w", err)
	}
	cleanup := func(cause error) error {
		_ = os.RemoveAll(home)
		return cause
	}
	b.cargoHome = home
	configPath := filepath.Join(home, "config.toml")
	// This private file contains a short-lived loopback capability, never the upstream token.
	sparse := "sparse+" + b.ClientURL("/")
	content := "[source.crates-io]\nreplace-with = \"hufu\"\n\n[source.hufu]\nregistry = \"" + sparse + "\"\n\n[registries.hufu]\nindex = \"" + sparse + "\"\ncredential-provider = \"cargo:token\"\n"

	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		return cleanup(fmt.Errorf("write temporary cargo config: %w", err))
	}
	b.cargoConfigPath = configPath
	return nil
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
		if b.cargoHome != "" {
			if err := os.RemoveAll(b.cargoHome); err != nil && b.closeErr == nil {
				b.closeErr = fmt.Errorf("remove temporary cargo home: %w", err)
			}
		}
		if b.ociConfigDir != "" {
			if err := os.RemoveAll(b.ociConfigDir); err != nil && b.closeErr == nil {
				b.closeErr = fmt.Errorf("remove temporary docker config: %w", err)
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

// CapabilitySegment returns the path marker carrying this bridge's capability.
// It is a path segment rather than a URL password so clients that cannot send a
// header can authenticate without writing the value into a credential file.
func (b *Bridge) CapabilitySegment() string {
	b.capMu.RLock()
	defer b.capMu.RUnlock()
	select {
	case <-b.closed:
		return ""
	default:
	}
	return "/c/" + base64.RawURLEncoding.EncodeToString(b.cap[:])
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
		// A distribution client reaches these two paths before it holds any
		// credential: the version probe returns the challenge, and the token
		// endpoint accepts the capability as a Basic password. Both are handled
		// before the capability gate so the standard flow can complete.
		if b.serveOCIAuth(w, r, r.URL.Path) {
			return
		}
		if b.driver == "oci" && strings.HasPrefix(r.URL.Path, "/v2/") {
			b.writeChallenge(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		b.stats.denied.Add(1)
		return
	}
	prefix := "/p/" + b.provider
	// Header-less clients carry the capability as a leading /c/<cap> segment;
	// strip it before routing so the upstream path stays exactly what the client
	// asked for.
	path := r.URL.Path
	if segment := b.urlCapability(r); segment != "" {
		path = strings.TrimPrefix(path, "/c/"+segment)
	}
	if path == "/v2/" || path == "/v2" {
		if b.serveOCIAuth(w, r, path) {
			return
		}
	}
	if path == tokenPath {
		if b.serveOCIAuth(w, r, path) {
			return
		}
	}
	nativeOCI := b.driver == "oci" && strings.HasPrefix(path, "/v2/")
	if !nativeOCI && !strings.HasPrefix(path, prefix+"/") {
		http.NotFound(w, r)
		return
	}
	upstreamPath := strings.TrimPrefix(path, prefix)
	if b.driver == "cargo" && upstreamPath == "/config.json" && r.URL.RawQuery == "" && (r.Method == "GET" || r.Method == "HEAD") {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == "GET" {
			fmt.Fprintf(w, `{"dl":%q,"api":%q}`, b.ClientURL("/crates/{crate}/{crate}-{version}.crate"), b.ClientURL(""))
		}
		return
	}
	if b.serveRegistryDiscovery(w, r, upstreamPath) {
		return
	}
	// The npm driver predates the registry driver split, so its requests must keep
	// resolving with the historical `npm` kind even when a caller passes registry.
	kind := "npm"
	if b.driver != "npm" && b.driver != "" {
		kind = "registry"
	}
	if b.driver == "pypi" && r.Method == http.MethodPost {
		if upstreamPath != "/legacy/" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.Error(w, "invalid upload path", http.StatusBadRequest)
			return
		}
		controller := http.NewResponseController(w)
		deadlineErr := controller.SetReadDeadline(time.Now().Add(30 * time.Second))
		project, upload, err := resource.PyPIUploadBody(r.Header, r.Body, r.ContentLength)
		if deadlineErr == nil {
			_ = controller.SetReadDeadline(time.Time{})
		}
		if err != nil {
			http.Error(w, "invalid upload", http.StatusBadRequest)
			return
		}
		defer func() { _ = upload.Close(); _ = os.Remove(upload.Name()) }()
		r = r.Clone(r.Context())
		r.Body = upload
		upstreamPath = "/legacy/" + string(project)
	}
	var cargoBody *os.File
	if b.driver == "cargo" && strings.HasPrefix(upstreamPath, resource.CargoPublishPath) {
		if r.Method != "PUT" || upstreamPath != resource.CargoPublishPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/octet-stream" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Encoding") != "" || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
			http.Error(w, "invalid Cargo upload", http.StatusBadRequest)
			return
		}
		if b.authorize == nil || !b.authorize.Authorize(r.Context(), b.provider, "", resource.CargoPublish) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		controller := http.NewResponseController(w)
		deadlineErr := controller.SetReadDeadline(time.Now().Add(30 * time.Second))
		name, data, err := resource.ParseCargoPublish(r.Body, r.ContentLength)
		if deadlineErr == nil {
			_ = controller.SetReadDeadline(time.Time{})
		}
		if err != nil {
			http.Error(w, "invalid Cargo upload", http.StatusBadRequest)
			return
		}
		cargoBody = data
		defer func() { _ = cargoBody.Close(); _ = os.Remove(cargoBody.Name()) }()
		upstreamPath = resource.CargoPublishPath + "/" + name
	}
	res, action, err := resource.ResolveDriver(kind, b.driver, r.Method, upstreamPath, r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid resource", http.StatusBadRequest)
		return
	}
	// npm's managed scope restricts which packages the bridge will touch. Other
	// drivers scope by their own resource grammar, so this check does not apply.
	if b.driver == "npm" && !strings.HasPrefix(string(res), b.scope+"/") {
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
	if cargoBody != nil {
		forwardReq.Body = cargoBody
		forwardReq.ContentLength = r.ContentLength
		forwardReq.URL.RawPath = ""
	}

	forwardReq.Header.Del("X-Hufu-Npm-Origin")
	if b.driver == "npm" {
		forwardReq.Header.Set("X-Hufu-Npm-Origin", b.baseURL)
	}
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
	if b.driver == "oci" && (resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusCreated) {
		if location := w.Header().Get("Location"); location != "" {
			u, err := url.Parse(location)
			if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/v2/") {
				w.Header().Del("Location")
			}
		}
	}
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
	// Native package clients differ: npm and cargo send a Bearer header, while
	// pip and OCI tooling authenticate through the URL. Accept both, matching the
	// configured driver, so a capability is never trusted from the wrong channel.
	if values := r.Header.Values("Authorization"); len(values) == 1 && strings.HasPrefix(values[0], "Bearer ") {
		return b.matchesCapability(strings.TrimPrefix(values[0], "Bearer "))
	}
	if b.driver == "cargo" {
		return b.matchesCapability(b.urlCapability(r))
	}
	if b.driver == "pypi" || b.driver == "oci" {
		// A distribution client sends the credential it obtained from the token
		// endpoint as a Bearer header, and `login` presents it as a Basic
		// password. The URL channel remains for header-less tooling.
		if password, ok := basicCapability(r); ok {
			return b.matchesCapability(password)
		}
		return b.matchesCapability(b.urlCapability(r))
	}
	if urlOnlyDriver(b.driver) {
		// Maven, NuGet, Composer and Hex clients are driven by a repository URL
		// and have nowhere to put a custom header, so the capability travels as a
		// path segment. A Basic password is also accepted because that is what
		// their own settings files hold when a mirror requires authentication.
		if password, ok := basicCapability(r); ok {
			return b.matchesCapability(password)
		}
		return b.matchesCapability(b.urlCapability(r))
	}
	return false
}

// urlOnlyDriver reports whether a driver's native client can only be pointed at
// an address, with no header channel available.
func urlOnlyDriver(driver string) bool {
	switch driver {
	case "maven", "nuget", "gems", "composer", "hex":
		return true
	}
	return false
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

func validDriver(driver string) bool {
	switch driver {
	case "npm", "pypi", "cargo", "oci", "maven", "nuget", "gems", "composer", "hex":
		return true
	}
	return false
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
