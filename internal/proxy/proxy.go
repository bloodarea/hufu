// Package proxy implements fixed-origin, bounded upstream forwarding.
package proxy

import (
	"context"
	"errors"
	"github.com/bloodarea/hufu/internal/resource"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	streamBufferSize       = 32 * 1024
	defaultDeviceStreams   = 16
	defaultGlobalStreams   = 256
	defaultDialTimeout     = 10 * time.Second
	defaultHeaderTimeout   = 30 * time.Second
	defaultStreamIdleLimit = 60 * time.Second
)

var (
	ErrPrivateNetworkDenied = errors.New("proxy: upstream address is not allowed")
	streamBuffers           = sync.Pool{New: func() any { b := make([]byte, streamBufferSize); return &b }}
	defaultGlobalLimiter    = &GlobalLimiter{limit: defaultGlobalStreams}
)

// GlobalLimiter enforces one service-wide stream cap when shared by Proxy instances.
type GlobalLimiter struct {
	mu     sync.Mutex
	limit  int
	active int
}

// NewGlobalLimiter constructs a limiter for use across all providers in a service.
func NewGlobalLimiter(maxStreams int) *GlobalLimiter {
	if maxStreams <= 0 {
		maxStreams = defaultGlobalStreams
	}
	return &GlobalLimiter{limit: maxStreams}
}

func (l *GlobalLimiter) tryAcquire() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit <= 0 {
		l.limit = defaultGlobalStreams
	}
	if l.active >= l.limit {
		return false
	}
	l.active++
	return true
}

func (l *GlobalLimiter) release() {
	l.mu.Lock()
	l.active--
	l.mu.Unlock()
}

// Resolver abstracts DNS lookup so outbound address validation can be tested
// deterministically. The returned addresses are the exact addresses Dial uses.
type Resolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

// DialContextFunc is an optional injection point for the final socket dial.
type DialContextFunc func(context.Context, string, string) (net.Conn, error)

// Config binds one proxy instance to one registered provider origin.
// BearerSource supplies a short-lived Authorization header for upstreams that
// reject a static credential. Distribution registries are the case that matters:
// Docker Hub and GHCR answer a Basic header with a Bearer challenge, so the PAT
// is only usable at their token service, never directly on the registry.
type BearerSource interface {
	// Authorization returns the full header value ("Bearer <token>") to send
	// upstream. It is called per request so a rotated or expired token is
	// replaced, and must not consult client-supplied state.
	Authorization(ctx context.Context) (string, error)
	// Learn absorbs authentication metadata from a refused response, typically a
	// `WWW-Authenticate` challenge naming a token service. It reports whether the
	// source can now mint a credential, so the proxy retries only when a retry
	// can plausibly succeed.
	Learn(headers http.Header) bool
	// Rejected is called when the upstream refused that header, so the source
	// can drop it. A source must not retry a credential the upstream denied.
	Rejected(ctx context.Context, authorization string)
}

type Config struct {
	PyPIIndexProject      resource.Resource
	PyPILegacyUpload      bool
	CargoPublicArchives   bool
	BaseURL               string
	AllowPrivateNetwork   bool
	PerDeviceStreams      int
	GlobalStreams         int // Additional per-Proxy cap; GlobalLimiter is the shared service-wide cap.
	StreamIdleTimeout     time.Duration
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
	Resolver              Resolver
	DialContext           DialContextFunc
	RedirectAllowlist     []string
	// RedirectGuard further restricts each hop after the origin check.
	RedirectGuard func(from, to *url.URL) bool
	// HideUpstreamLocation suppresses redirect destinations and error details
	// from upstreams that issue signed download URLs.
	HideUpstreamLocation bool
	GlobalLimiter        *GlobalLimiter // Shared across providers; defaults to the process-wide limiter.
	// Bearer, when set, replaces the caller-supplied Authorization with a
	// per-request token from this source. It exists for registries whose
	// distribution API only accepts a token minted by their own token service.
	Bearer BearerSource
	// ExtraHeaders are server-owned credential headers written onto the outgoing
	// request. They exist for ecosystems whose protocol names the credential
	// header itself (Hex uses X-Hex-Api-Key rather than Authorization). A header
	// listed here replaces any client value of the same name.
	ExtraHeaders http.Header
}

type Proxy struct {
	pypiIndexProject     resource.Resource
	pypiLegacyUpload     bool
	cargoPublicArchives  bool
	base                 *url.URL
	allowPrivateNetwork  bool
	resolver             Resolver
	dial                 DialContextFunc
	client               *http.Client
	transport            *http.Transport
	idleTimeout          time.Duration
	dialTimeout          time.Duration
	perDeviceStreams     int
	globalStreams        int
	redirectOrigins      map[string]struct{}
	hideUpstreamLocation bool
	globalLimiter        *GlobalLimiter
	mu                   sync.Mutex
	deviceActive         map[string]int
	globalActive         int
	bearer               BearerSource
	extraHeaders         http.Header
}

type deviceContextKey struct{}

// ContextWithDeviceID binds an authenticated device identifier to a request.
// The caller must provide an ID derived from its authenticated session.
func ContextWithDeviceID(ctx context.Context, deviceID string) context.Context {
	return context.WithValue(ctx, deviceContextKey{}, strings.TrimSpace(deviceID))
}

// New validates the fixed provider origin and prepares its guarded transport.
func New(cfg Config) (*Proxy, error) {
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base == nil || base.Host == "" || base.Hostname() == "" || base.User != nil || base.Opaque != "" || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("proxy: invalid provider base URL")
	}
	base.Scheme = strings.ToLower(base.Scheme)
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, errors.New("proxy: provider URL must use HTTP or HTTPS")
	}
	if strings.Contains(base.Host, "%") {
		return nil, errors.New("proxy: zone-scoped provider addresses are not supported")
	}

	perDevice := cfg.PerDeviceStreams
	if perDevice <= 0 {
		perDevice = defaultDeviceStreams
	}
	global := cfg.GlobalStreams
	if global <= 0 {
		global = defaultGlobalStreams
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	headerTimeout := cfg.ResponseHeaderTimeout
	if headerTimeout <= 0 {
		headerTimeout = defaultHeaderTimeout
	}
	idleTimeout := cfg.StreamIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultStreamIdleLimit
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dial := cfg.DialContext
	if dial == nil {
		dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
		dial = dialer.DialContext
	}

	allowed := make(map[string]struct{}, len(cfg.RedirectAllowlist))
	for _, candidate := range cfg.RedirectAllowlist {
		parsed, parseErr := url.Parse(candidate)
		if parseErr != nil || parsed == nil || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
			return nil, errors.New("proxy: invalid redirect allowlist origin")
		}
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, errors.New("proxy: redirect allowlist must contain HTTP origins")
		}
		allowed[originKey(parsed)] = struct{}{}
	}

	if cfg.GlobalLimiter == nil {
		cfg.GlobalLimiter = defaultGlobalLimiter
	}
	p := &Proxy{
		pypiIndexProject:     cfg.PyPIIndexProject,
		pypiLegacyUpload:     cfg.PyPILegacyUpload,
		base:                 base,
		allowPrivateNetwork:  cfg.AllowPrivateNetwork,
		resolver:             resolver,
		dial:                 dial,
		idleTimeout:          idleTimeout,
		dialTimeout:          dialTimeout,
		perDeviceStreams:     perDevice,
		globalStreams:        global,
		redirectOrigins:      allowed,
		hideUpstreamLocation: cfg.HideUpstreamLocation,
		globalLimiter:        cfg.GlobalLimiter,
		deviceActive:         make(map[string]int),
		bearer:               cfg.Bearer,
		cargoPublicArchives:  cfg.CargoPublicArchives,
		extraHeaders:         cfg.ExtraHeaders,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          global,
		MaxIdleConnsPerHost:   global,
		MaxConnsPerHost:       global,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		ExpectContinueTimeout: time.Second,
	}
	transport.DialContext = p.dialValidated
	p.transport = transport
	p.client = &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 {
				return nil
			}
			previous := via[len(via)-1].URL
			if !sameOrigin(previous, req.URL) {
				if _, ok := allowed[originKey(req.URL)]; !ok {
					return http.ErrUseLastResponse
				}
			}
			if cfg.RedirectGuard != nil {
				from, to := *previous, *req.URL
				if !cfg.RedirectGuard(&from, &to) {
					return http.ErrUseLastResponse
				}
			}
			// Go constructs each hop with headers copied from the initial
			// request. Do not restore credentials after crossing origins,
			// including for a same-origin hop on the destination.
			original := via[0].URL
			for _, hop := range via {
				if !sameOrigin(original, hop.URL) || !sameOrigin(original, req.URL) {
					stripAuthenticationHeaders(req.Header)
					for name := range p.extraHeaders {
						req.Header.Del(name)
					}
					req.Header.Del("Referer")
					break
				}
			}
			if len(via) >= 10 {
				return errors.New("proxy: too many upstream redirects")
			}
			return nil
		},
	}
	return p, nil
}

// CloseIdleConnections releases keep-alive sockets owned by this proxy.
func (p *Proxy) CloseIdleConnections() {
	if p != nil && p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}

func originKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else if strings.EqualFold(u.Scheme, "http") {
			port = "80"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(host, port)
}

func sameOrigin(a, b *url.URL) bool {
	return originKey(a) == originKey(b)
}

func (p *Proxy) dialValidated(ctx context.Context, network, address string) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, p.dialTimeout)
	defer cancel()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("proxy: invalid upstream address")
	}
	ips, err := p.resolveAndValidate(dialCtx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		validatedAddress := net.JoinHostPort(ip.String(), port)
		conn, dialErr := p.dial(dialCtx, network, validatedAddress)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("proxy: upstream address resolution returned no usable IP")
	}
	return nil, lastErr
}

func (p *Proxy) resolveAndValidate(ctx context.Context, host string) ([]net.IP, error) {
	if strings.Contains(host, "%") {
		return nil, ErrPrivateNetworkDenied
	}
	var found []net.IP
	if literal := net.ParseIP(host); literal != nil {
		found = []net.IP{literal}
	} else {
		addresses, err := p.resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, ErrDNSResolution
		}
		found = make([]net.IP, 0, len(addresses))
		for _, address := range addresses {
			if address.IP == nil {
				return nil, errors.New("proxy: upstream DNS returned an invalid address")
			}
			found = append(found, address.IP)
		}
	}
	if len(found) == 0 {
		return nil, errors.New("proxy: upstream DNS returned no addresses")
	}
	providerHost := strings.TrimSuffix(p.base.Hostname(), ".")
	allowPrivateHost := p.allowPrivateNetwork && strings.EqualFold(strings.TrimSuffix(host, "."), providerHost)
	for _, ip := range found {
		if !allowPrivateHost && disallowedIP(ip) {
			return nil, ErrPrivateNetworkDenied
		}
	}
	return found, nil
}

func disallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.To4() != nil {
		ip = ip.To4()
	} else if ip.To16() != nil {
		ip = ip.To16()
	} else {
		return true
	}
	parsed := net.IP(ip)
	return parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() || parsed.IsUnspecified()
}

func (p *Proxy) acquire(deviceID string) (func(), int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.deviceActive[deviceID] >= p.perDeviceStreams {
		return nil, http.StatusTooManyRequests
	}
	if p.globalActive >= p.globalStreams || !p.globalLimiter.tryAcquire() {
		return nil, http.StatusServiceUnavailable
	}
	p.deviceActive[deviceID]++
	p.globalActive++
	return func() {
		p.mu.Lock()
		p.deviceActive[deviceID]--
		if p.deviceActive[deviceID] == 0 {
			delete(p.deviceActive, deviceID)
		}
		p.globalActive--
		p.globalLimiter.release()
		p.mu.Unlock()
	}, 0
}

// ServeHTTP forwards one authenticated device request to this provider's fixed
// origin. It never uses the inbound Host header or an inbound absolute URL.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, incoming *http.Request) {
	if p == nil || incoming == nil || incoming.URL == nil {
		http.Error(w, "invalid proxy request", http.StatusBadRequest)
		return
	}
	deviceID, _ := incoming.Context().Value(deviceContextKey{}).(string)
	if deviceID == "" {
		http.Error(w, "authenticated device context required", http.StatusUnauthorized)
		return
	}
	requestPath, err := normalizedPath(incoming.URL)
	if err != nil {
		http.Error(w, "invalid upstream path", http.StatusBadRequest)
		return
	}
	target := *p.base
	basePath := path.Clean("/" + strings.TrimLeft(p.base.Path, "/"))
	if basePath == "/" {
		basePath = ""
	}
	target.Path = basePath + requestPath
	if p.pypiLegacyUpload && incoming.Method == http.MethodPost && requestPath == "/legacy" {
		target.Path += "/"
	}
	publicArchive := p.cargoPublicArchives && p.base.Scheme == "https" && p.base.Host == "index.crates.io" && basePath == "" && strings.HasPrefix(requestPath, "/crates/")
	if publicArchive {
		if (incoming.Method != http.MethodGet && incoming.Method != http.MethodHead) || incoming.ContentLength != 0 || len(incoming.TransferEncoding) != 0 || len(incoming.Trailer) != 0 {
			http.Error(w, "invalid archive request", http.StatusBadRequest)
			return
		}
		target.Host = "static.crates.io"
	}
	// Distribution's upload-start route includes a trailing slash.
	if p.bearer != nil && incoming.Method == http.MethodPost &&
		strings.HasSuffix(incoming.URL.Path, "/blobs/uploads/") &&
		strings.HasSuffix(target.Path, "/blobs/uploads") {
		target.Path += "/"
	}
	if target.Path == "" {
		target.Path = "/"
	}
	target.RawPath = ""
	target.RawQuery = incoming.URL.RawQuery
	// A mount references two repositories, while the authorized request
	// addresses only the destination. Fall back to a regular blob upload.
	if p.bearer != nil && incoming.Method == http.MethodPost && strings.HasSuffix(strings.TrimRight(target.Path, "/"), "/blobs/uploads") {
		q := target.Query()
		if q.Has("mount") || q.Has("from") {
			q.Del("mount")
			q.Del("from")
			target.RawQuery = q.Encode()
		}
	}
	target.ForceQuery = incoming.URL.ForceQuery
	target.Fragment = ""

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming response writer required", http.StatusInternalServerError)
		return
	}
	release, limitStatus := p.acquire(deviceID)
	if release == nil {
		if limitStatus == http.StatusTooManyRequests {
			http.Error(w, "device proxy stream limit reached", limitStatus)
		} else {
			http.Error(w, "service proxy stream limit reached", limitStatus)
		}
		return
	}
	defer release()

	streamCtx, cancel := context.WithCancel(incoming.Context())
	activity := newActivityTimer(p.idleTimeout, cancel)
	var uploadDone chan struct{}
	var stopBodyClose func() bool
	defer func() {
		activity.stop()
		cancel()
		if stopBodyClose != nil {
			stopBodyClose()
		}
		if incoming.Body != nil && incoming.Body != http.NoBody {
			_ = incoming.Body.Close()
		}
		if uploadDone != nil {
			<-uploadDone
		}
	}()

	var requestBody io.Reader
	var pipeWriter *io.PipeWriter
	if incoming.Body != nil && incoming.Body != http.NoBody {
		pipeReader, writer := io.Pipe()
		requestBody = pipeReader
		pipeWriter = writer
	}
	outgoing, err := http.NewRequestWithContext(streamCtx, incoming.Method, target.String(), requestBody)
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		if pipeWriter != nil {
			_ = pipeWriter.Close()
		}
		return
	}
	outgoing.ContentLength = incoming.ContentLength
	outgoing.Header = cloneHeader(incoming.Header)
	removeHopByHopHeaders(outgoing.Header)
	// Server-owned credential headers are written after the client's map has been
	// cloned, so a client value never survives. A nil value means "do not send
	// this header at all", which lets a driver that names its own credential
	// header suppress Authorization.
	for name, values := range p.extraHeaders {
		if values == nil {
			outgoing.Header.Del(name)
			continue
		}
		outgoing.Header.Del(name)
		for _, value := range values {
			outgoing.Header.Add(name, value)
		}
	}
	if publicArchive {
		outgoing.Header = make(http.Header)
	}
	pypiIndex := p.pypiIndexProject != "" && incoming.Method == http.MethodGet &&
		strings.HasPrefix(requestPath, "/simple/") && strings.Count(requestPath, "/") == 2
	if pypiIndex {
		outgoing.Header.Del("Accept-Encoding")
	}
	metadata, rewriteMetadata := npmMetadataRequest(incoming)
	if rewriteMetadata {
		outgoing.Header.Del("Accept-Encoding") // net/http transparently decodes gzip
		outgoing.Header.Del("If-None-Match")
		outgoing.Header.Del("If-Modified-Since")
		outgoing.Header.Del("Range")
	}
	outgoing.Host = target.Host
	if len(incoming.Trailer) > 0 {
		outgoing.Trailer = cloneHeader(incoming.Trailer)
	}
	if p.bearer != nil && pipeWriter != nil {
		// Obtain the registry's approved realm before transmitting a write body.
		// The v2 probe has no body or credentials and never follows redirects.
		version := *p.base
		version.Path = basePath + "/v2/"
		version.RawPath = ""
		probe, err := http.NewRequestWithContext(streamCtx, http.MethodGet, version.String(), nil)
		if err != nil {
			_ = pipeWriter.Close()
			http.Error(w, "invalid upstream request", http.StatusBadGateway)
			return
		}
		resp, err := p.transport.RoundTrip(probe)
		if err != nil {
			_ = pipeWriter.Close()
			http.Error(w, "upstream authentication probe failed", http.StatusBadGateway)
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !p.bearer.Learn(resp.Header) {
			_ = pipeWriter.Close()
			http.Error(w, "upstream authentication challenge unavailable", http.StatusBadGateway)
			return
		}
		authorization, err := p.bearer.Authorization(streamCtx)
		if err != nil {
			_ = pipeWriter.Close()
			http.Error(w, "upstream credential unavailable", http.StatusBadGateway)
			return
		}
		outgoing.Header.Set("Authorization", authorization)
	}
	if pipeWriter != nil {
		source := incoming.Body
		stopBodyClose = context.AfterFunc(streamCtx, func() { _ = source.Close() })
		uploadDone = make(chan struct{})
		go func() {
			defer close(uploadDone)
			buffer := getStreamBuffer()
			_, copyErr := io.CopyBuffer(pipeWriter, &activityReadCloser{ReadCloser: source, activity: activity}, *buffer)
			putStreamBuffer(buffer)
			if copyErr != nil {
				_ = pipeWriter.CloseWithError(copyErr)
				return
			}
			_ = pipeWriter.Close()
		}()
	}

	response, err := p.client.Do(outgoing)
	if err != nil {
		if errors.Is(streamCtx.Err(), context.DeadlineExceeded) || errors.Is(streamCtx.Err(), context.Canceled) && incoming.Context().Err() == nil {
			http.Error(w, "upstream stream timed out", http.StatusGatewayTimeout)
		} else {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		}
		return
	}
	// A distribution registry refuses a static credential and replies with the
	// token service it wants. Learn that and retry once with a minted token.
	// Retrying is only possible for a body-less request, because the upload pipe
	// above has already been drained by the first attempt.
	if response.StatusCode == http.StatusUnauthorized && p.bearer != nil && requestBody == nil {
		learned := p.bearer.Learn(response.Header)
		_ = response.Body.Close()
		if !learned {
			http.Error(w, "upstream unauthorized", http.StatusUnauthorized)
			return
		}
		authorization, authErr := p.bearer.Authorization(streamCtx)
		if authErr != nil {
			http.Error(w, "upstream credential unavailable", http.StatusBadGateway)
			return
		}
		retry, buildErr := http.NewRequestWithContext(streamCtx, incoming.Method, target.String(), nil)
		if buildErr != nil {
			http.Error(w, "invalid upstream request", http.StatusBadRequest)
			return
		}
		retry.ContentLength = 0
		retry.Header = cloneHeader(outgoing.Header)
		retry.Header.Set("Authorization", authorization)
		retry.Host = target.Host
		retried, retryErr := p.client.Do(retry)
		if retryErr != nil {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}
		if retried.StatusCode == http.StatusUnauthorized {
			p.bearer.Rejected(streamCtx, authorization)
		}
		response = retried
	}
	deferredBody := response.Body
	defer deferredBody.Close()

	if p.bearer != nil && response.StatusCode >= 300 && response.StatusCode < 400 && response.StatusCode != http.StatusNotModified {
		http.Error(w, "upstream registry redirect unavailable", http.StatusBadGateway)
		return
	}
	if p.hideUpstreamLocation && response.StatusCode >= 300 && response.StatusCode != http.StatusNotModified {
		status := response.StatusCode
		if status < 400 {
			status = http.StatusBadGateway
		}
		// Redirect and error bodies may also contain a signed destination.
		http.Error(w, "upstream download unavailable", status)
		return
	}
	if media := pypiIndexMedia(response.Header.Get("Content-Type")); pypiIndex && response.StatusCode == http.StatusOK && media != "" {
		data, err := readBounded(response.Body, maxPyPIIndexMetadata+1)
		if err != nil || len(data) > maxPyPIIndexMetadata || response.Request == nil ||
			response.Header.Get("Content-Encoding") != "" {
			http.Error(w, "Python index metadata unavailable", http.StatusBadGateway)
			return
		}
		page := *response.Request.URL
		// Index requests were normalized upstream, but pip always consumes its
		// per-project page at a directory URL.
		if strings.Count(strings.TrimPrefix(page.Path, basePath), "/") == 2 {
			page.Path += "/"
			page.RawPath = ""
		}
		data, err = rewritePyPIIndex(data, media, &page, basePath, p.pypiIndexProject)
		if err != nil {
			http.Error(w, "invalid Python index metadata", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	if rewriteMetadata && response.StatusCode == http.StatusOK && jsonMediaType(response.Header.Get("Content-Type")) {
		p.writeNPMMetadata(w, response, metadata, basePath, activity)
		return
	}
	copyResponseHeaders(w.Header(), response.Header)
	if p.hideUpstreamLocation {
		for name := range w.Header() {
			if upstreamLocationHeader(name) {
				w.Header().Del(name)
			}
		}
	}
	// A distribution client must continue uploads through the authenticated
	// bridge, not follow an absolute URL directly to a registry.
	if p.bearer != nil && (response.StatusCode == http.StatusAccepted || response.StatusCode == http.StatusCreated) {
		if raw := w.Header().Get("Location"); raw != "" {
			u, err := url.Parse(raw)
			switch {
			case err != nil, u.User != nil, u.Opaque != "", u.Fragment != "":
				w.Header().Del("Location")
			case u.Scheme != "" || u.Host != "":
				if strings.EqualFold(u.Scheme, p.base.Scheme) && strings.EqualFold(u.Host, p.base.Host) && strings.HasPrefix(u.Path, "/v2/") {
					w.Header().Set("Location", u.RequestURI())
				} else {
					w.Header().Del("Location")
				}
			}
		}
	}
	for key := range response.Trailer {
		canonical := http.CanonicalHeaderKey(key)
		if allowedResponseHeader(canonical) && !(p.hideUpstreamLocation && upstreamLocationHeader(canonical)) {
			w.Header().Add("Trailer", canonical)
		}
	}
	w.WriteHeader(response.StatusCode)
	writer := &flushWriter{ResponseWriter: w, flusher: flusher, idleTimeout: p.idleTimeout}
	body := &activityReadCloser{ReadCloser: response.Body, activity: activity}
	buffer := getStreamBuffer()
	_, copyErr := io.CopyBuffer(writer, body, *buffer)
	putStreamBuffer(buffer)
	if copyErr != nil {
		// A framed tunnel must not append a successful end marker to a
		// truncated upstream body, even when Content-Length was absent.
		if sink, ok := w.(interface{ AbortProxyStream() }); ok {
			sink.AbortProxyStream()
		}
		return
	}
	for key, values := range response.Trailer {
		canonical := http.CanonicalHeaderKey(key)
		if !allowedResponseHeader(canonical) || p.hideUpstreamLocation && upstreamLocationHeader(canonical) {
			continue
		}
		for _, value := range values {
			w.Header().Add(http.TrailerPrefix+canonical, value)
		}
	}
}

func getStreamBuffer() *[]byte {
	buffer := streamBuffers.Get().(*[]byte)
	if len(*buffer) != streamBufferSize {
		*buffer = make([]byte, streamBufferSize)
	}
	return buffer
}

func putStreamBuffer(buffer *[]byte) {
	streamBuffers.Put(buffer)
}

func normalizedPath(requestURL *url.URL) (string, error) {
	if requestURL == nil || requestURL.IsAbs() || requestURL.Host != "" || requestURL.Scheme != "" || requestURL.Opaque != "" {
		return "", errors.New("absolute upstream URL is not allowed")
	}
	decoded := requestURL.Path
	if requestURL.RawPath != "" {
		pathValue, err := url.PathUnescape(requestURL.RawPath)
		if err != nil || pathValue != decoded {
			return "", errors.New("invalid encoded path")
		}
	}
	if strings.Contains(decoded, "\\") || strings.IndexFunc(decoded, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", errors.New("invalid path character")
	}
	for _, segment := range strings.Split(decoded, "/") {
		if segment == "." || segment == ".." {
			return "", errors.New("path traversal is not allowed")
		}
	}
	return path.Clean("/" + strings.TrimLeft(decoded, "/")), nil
}

func cloneHeader(src http.Header) http.Header {
	// Request headers are subsequently mutated; keep even a nil input writable.
	if src == nil {
		return make(http.Header)
	}
	return src.Clone()
}

func removeHopByHopHeaders(header http.Header) {
	for _, connectionValue := range header.Values("Connection") {
		for _, name := range strings.Split(connectionValue, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(key)
	}
}

func stripAuthenticationHeaders(header http.Header) {
	for _, key := range []string{
		"Authorization", "Proxy-Authorization", "Cookie", "Cookie2",
		"X-Api-Key", "X-Auth-Token", "X-Access-Token", "X-Secret",
	} {
		header.Del(key)
	}
}

func allowedResponseHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Set-Cookie", "Www-Authenticate":
		return false
	default:
		return true
	}
}

func upstreamLocationHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Location", "Content-Location", "Link", "Refresh":
		return true
	default:
		return false
	}
}

func copyResponseHeaders(dst, src http.Header) {
	filtered := cloneHeader(src)
	removeHopByHopHeaders(filtered)
	for key, values := range filtered {
		canonical := http.CanonicalHeaderKey(key)
		if !allowedResponseHeader(canonical) {
			continue
		}
		for _, value := range values {
			dst.Add(canonical, value)
		}
	}
}

type activityTimer struct {
	mu      sync.Mutex
	timer   *time.Timer
	idle    time.Duration
	stopped bool
}

func newActivityTimer(idle time.Duration, cancel context.CancelFunc) *activityTimer {
	return &activityTimer{timer: time.AfterFunc(idle, cancel), idle: idle}
}

func (a *activityTimer) touch() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.stopped {
		a.timer.Reset(a.idle)
	}
}

func (a *activityTimer) stop() {
	a.mu.Lock()
	a.stopped = true
	a.timer.Stop()
	a.mu.Unlock()
}

type activityReadCloser struct {
	io.ReadCloser
	activity *activityTimer
}

func (r *activityReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		r.activity.touch()
	}
	return n, err
}

type flushWriter struct {
	http.ResponseWriter
	flusher     http.Flusher
	idleTimeout time.Duration
}

func (w *flushWriter) Write(p []byte) (int, error) {
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(w.idleTimeout))
	n, err := w.ResponseWriter.Write(p)
	w.flusher.Flush()
	return n, err
}
