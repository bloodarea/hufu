// Package proxy implements fixed-origin, bounded upstream forwarding.
package proxy

import (
	"context"
	"errors"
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
type Config struct {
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
	GlobalLimiter         *GlobalLimiter // Shared across providers; defaults to the process-wide limiter.
}

type Proxy struct {
	base                *url.URL
	allowPrivateNetwork bool
	resolver            Resolver
	dial                DialContextFunc
	client              *http.Client
	transport           *http.Transport
	idleTimeout         time.Duration
	dialTimeout         time.Duration
	perDeviceStreams    int
	globalStreams       int
	redirectOrigins     map[string]struct{}
	globalLimiter       *GlobalLimiter
	mu                  sync.Mutex
	deviceActive        map[string]int
	globalActive        int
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
		base:                base,
		allowPrivateNetwork: cfg.AllowPrivateNetwork,
		resolver:            resolver,
		dial:                dial,
		idleTimeout:         idleTimeout,
		dialTimeout:         dialTimeout,
		perDeviceStreams:    perDevice,
		globalStreams:       global,
		redirectOrigins:     allowed,
		globalLimiter:       cfg.GlobalLimiter,
		deviceActive:        make(map[string]int),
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
				stripAuthenticationHeaders(req.Header)
				if _, ok := allowed[originKey(req.URL)]; !ok {
					return http.ErrUseLastResponse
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
			return nil, errors.New("proxy: upstream DNS resolution failed")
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
	if target.Path == "" {
		target.Path = "/"
	}
	target.RawPath = ""
	target.RawQuery = incoming.URL.RawQuery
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
	outgoing.Host = target.Host
	if len(incoming.Trailer) > 0 {
		outgoing.Trailer = cloneHeader(incoming.Trailer)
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
	defer response.Body.Close()

	copyResponseHeaders(w.Header(), response.Header)
	for key := range response.Trailer {
		canonical := http.CanonicalHeaderKey(key)
		if allowedResponseHeader(canonical) {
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
		return
	}
	for key, values := range response.Trailer {
		canonical := http.CanonicalHeaderKey(key)
		if !allowedResponseHeader(canonical) {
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
	dst := make(http.Header, len(src))
	for key, values := range src {
		dst[key] = append([]string(nil), values...)
	}
	return dst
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
