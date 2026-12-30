// Proxy tests cover DNS rebinding, private-network and redirect policy, sensitive-header stripping, traversal rejection, concurrency limits, idle timeouts, and bounded streaming; network fixtures must remain deterministic.
package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type resolverFunc func(context.Context, string) ([]net.IPAddr, error)

func (f resolverFunc) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return f(ctx, host)
}

func newRequest(method, target, device string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req = req.WithContext(ContextWithDeviceID(req.Context(), device))
	return req
}

func TestRejectPrivateNetworkAddresses(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.255.255.254", "::1", "169.254.10.20", "fe80::1",
		"10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "fc00::1",
		"ff02::1", "224.0.0.1", "0.0.0.0",
	}
	for _, value := range blocked {
		t.Run(value, func(t *testing.T) {
			if !disallowedIP(net.ParseIP(value)) {
				t.Fatalf("expected %s to be denied", value)
			}
		})
	}
	for _, value := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if disallowedIP(net.ParseIP(value)) {
			t.Errorf("expected public address %s to be allowed", value)
		}
	}

	var dialCalls atomic.Int32
	p, err := New(Config{
		BaseURL: "http://private-origin.test",
		Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("10.2.3.4")}}, nil
		}),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("unexpected dial")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, newRequest(http.MethodGet, "/resource", "device-a", nil))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", w.Code)
	}
	if dialCalls.Load() != 0 {
		t.Fatal("private address reached the socket dialer")
	}
}

func TestPrivateNetworkRequiresProviderOptIn(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "private-ok")
	}))
	defer upstream.Close()
	p, err := New(Config{
		BaseURL:             "http://internal-origin.test:" + strings.TrimPrefix(upstream.URL, "http://127.0.0.1:"),
		AllowPrivateNetwork: true,
		Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, newRequest(http.MethodGet, "/resource", "device-a", nil))
	if w.Code != http.StatusOK || w.Body.String() != "private-ok" {
		t.Fatalf("allow_private_network did not permit configured origin: status=%d body=%q", w.Code, w.Body.String())
	}
}

func TestPrivateNetworkOptInDoesNotAllowOtherHosts(t *testing.T) {
	var destinationCalls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		destinationCalls.Add(1)
		io.WriteString(w, "unexpected")
	}))
	defer destination.Close()
	destinationURL := strings.Replace(destination.URL, "127.0.0.1", "redirect-origin.test", 1)
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destinationURL, http.StatusFound)
	}))
	defer source.Close()
	p, err := New(Config{
		BaseURL:             source.URL,
		AllowPrivateNetwork: true,
		RedirectAllowlist:   []string{destinationURL},
		Resolver: resolverFunc(func(_ context.Context, host string) ([]net.IPAddr, error) {
			if host != "redirect-origin.test" {
				return nil, errors.New("unexpected host")
			}
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, newRequest(http.MethodGet, "/", "device-a", nil))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want blocked redirect 502", w.Code)
	}
	if destinationCalls.Load() != 0 {
		t.Fatal("Provider private-network opt-in allowed another private redirect host")
	}
}

func TestDNSRebindingUsesValidatedAddressWithoutSecondLookup(t *testing.T) {
	var lookupCalls atomic.Int32
	var dialAddress string
	p, err := New(Config{
		BaseURL: "http://rebinding-origin.test",
		Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			if lookupCalls.Add(1) == 1 {
				return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
			}
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}),
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			dialAddress = address
			return nil, errors.New("test dial stop")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, newRequest(http.MethodGet, "/", "device-a", nil))
	if lookupCalls.Load() != 1 {
		t.Fatalf("resolver called %d times; want exactly once", lookupCalls.Load())
	}
	if dialAddress != "1.1.1.1:80" {
		t.Fatalf("dial used %q; want validated first answer 1.1.1.1:80", dialAddress)
	}
}

func TestFixedOriginIgnoresInboundHost(t *testing.T) {
	var seenHost, seenPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		seenPath = r.URL.RequestURI()
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	p, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	request := newRequest(http.MethodGet, "/packages/a?download=1", "device-a", nil)
	request.Host = "attacker.example"
	w := httptest.NewRecorder()
	p.ServeHTTP(w, request)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if seenHost != strings.TrimPrefix(upstream.URL, "http://") {
		t.Fatalf("upstream Host = %q, fixed origin host = %q", seenHost, strings.TrimPrefix(upstream.URL, "http://"))
	}
	if seenPath != "/packages/a?download=1" {
		t.Fatalf("upstream path/query = %q", seenPath)
	}
}

func TestAbsoluteProxyURLIsRejected(t *testing.T) {
	p, err := New(Config{BaseURL: "https://registered.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	request := newRequest(http.MethodGet, "http://attacker.example/steal", "device-a", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, request)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("absolute-form target status = %d, want 400", w.Code)
	}
}

func TestCrossOriginRedirectStripsAuthenticationHeaders(t *testing.T) {
	var gotAuthorization, gotCookie, gotProxyAuthorization string
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotProxyAuthorization = r.Header.Get("Proxy-Authorization")
		io.WriteString(w, "redirected")
	}))
	defer destination.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/asset", http.StatusFound)
	}))
	defer source.Close()
	p, err := New(Config{
		BaseURL:             source.URL,
		AllowPrivateNetwork: true,
		RedirectAllowlist:   []string{destination.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	request := newRequest(http.MethodGet, "/download", "device-a", nil)
	request.Header.Set("Authorization", "Bearer test-only")
	request.Header.Set("Cookie", "session=test-only")
	request.Header.Set("Proxy-Authorization", "Basic test-only")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, request)
	if w.Code != http.StatusOK || w.Body.String() != "redirected" {
		t.Fatalf("status=%d body=%q", w.Code, w.Body.String())
	}
	if gotAuthorization != "" || gotCookie != "" || gotProxyAuthorization != "" {
		t.Fatalf("cross-origin credentials leaked: authorization=%q cookie=%q proxy-authorization=%q", gotAuthorization, gotCookie, gotProxyAuthorization)
	}
}

func TestSameOriginRedirectIsFollowed(t *testing.T) {
	var authorization string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/finish", http.StatusFound)
			return
		}
		authorization = r.Header.Get("Authorization")
		io.WriteString(w, "finished")
	}))
	defer upstream.Close()
	p, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	request := newRequest(http.MethodGet, "/start", "device-a", nil)
	request.Header.Set("Authorization", "Bearer same-origin")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, request)
	if w.Code != http.StatusOK || w.Body.String() != "finished" || authorization != "Bearer same-origin" {
		t.Fatalf("same-origin redirect was not preserved: status=%d body=%q auth=%q", w.Code, w.Body.String(), authorization)
	}
}

func TestUnlistedCrossOriginRedirectIsNotFollowed(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var destinationCalls atomic.Int32
			destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { destinationCalls.Add(1) }))
			defer destination.Close()
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", destination.URL)
				w.WriteHeader(status)
			}))
			defer source.Close()
			p, err := New(Config{BaseURL: source.URL, AllowPrivateNetwork: true})
			if err != nil {
				t.Fatal(err)
			}
			defer p.CloseIdleConnections()
			w := httptest.NewRecorder()
			p.ServeHTTP(w, newRequest(http.MethodGet, "/", "device-a", nil))
			if w.Code != status {
				t.Fatalf("status = %d, want %d", w.Code, status)
			}
			if destinationCalls.Load() != 0 {
				t.Fatal("unlisted cross-origin redirect was followed")
			}
		})
	}
}

func TestResponseStripsSensitiveHeaders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Trailer", "Set-Cookie")
		w.Header().Add("Trailer", "WWW-Authenticate")
		w.Header().Set("X-Visible", "yes")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok")
		w.Header().Set("Set-Cookie", "session=private-trailer")
		w.Header().Set("WWW-Authenticate", "Basic realm=private-trailer")
	}))
	defer upstream.Close()
	p, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, newRequest(http.MethodGet, "/", "device-a", nil))
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get(http.TrailerPrefix+"Set-Cookie") != "" || w.Header().Get(http.TrailerPrefix+"Www-Authenticate") != "" || strings.Contains(w.Header().Get("Trailer"), "Set-Cookie") || strings.Contains(w.Header().Get("Trailer"), "Authenticate") {
		t.Fatalf("sensitive response headers leaked: %#v", w.Header())
	}
	if w.Header().Get("X-Visible") != "yes" {
		t.Fatal("non-sensitive response header was lost")
	}
}

func TestLargeResponseStreamHasBoundedAllocation(t *testing.T) {
	const payloadSize = 16 * 1024 * 1024
	chunk := make([]byte, streamBufferSize)
	for i := range chunk {
		chunk[i] = 'a'
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(payloadSize))
		remaining := payloadSize
		for remaining > 0 {
			part := chunk
			if remaining < len(part) {
				part = part[:remaining]
			}
			n, err := w.Write(part)
			if err != nil {
				return
			}
			remaining -= n
		}
	}))
	defer upstream.Close()
	p, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	w := &discardWriter{header: make(http.Header)}
	request := newRequest(http.MethodGet, "/large", "device-a", nil)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	p.ServeHTTP(w, request)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	if w.status != http.StatusOK || w.written != payloadSize {
		t.Fatalf("stream status=%d bytes=%d, want 200 and %d", w.status, w.written, payloadSize)
	}
	if allocated >= payloadSize/4 {
		t.Fatalf("stream allocated %d bytes for %d-byte payload; expected bounded allocation below %d", allocated, payloadSize, payloadSize/4)
	}
	t.Logf("payload=%d bytes; TotalAlloc delta=%d bytes; bound=%d bytes", payloadSize, allocated, payloadSize/4)
}

func TestLargeRequestBodyIsForwardedAsStream(t *testing.T) {
	const payloadSize = int64(8 * 1024 * 1024)
	var received atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		received.Store(n)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	p, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	request := newRequest(http.MethodPost, "/upload", "device-a", &repeatReader{remaining: payloadSize})
	request.ContentLength = payloadSize
	w := httptest.NewRecorder()
	p.ServeHTTP(w, request)
	if w.Code != http.StatusNoContent || received.Load() != payloadSize {
		t.Fatalf("status=%d received=%d, want 204 and %d", w.Code, received.Load(), payloadSize)
	}
}

func TestDeviceAndServiceConcurrencyLimitsReturnImmediately(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		io.WriteString(w, "done")
	}))
	defer upstream.Close()
	limiter := NewGlobalLimiter(1)
	p, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true, PerDeviceStreams: 1, GlobalLimiter: limiter})
	if err != nil {
		t.Fatal(err)
	}
	defer p.CloseIdleConnections()
	otherProvider, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true, PerDeviceStreams: 1, GlobalLimiter: limiter})
	if err != nil {
		t.Fatal(err)
	}
	defer otherProvider.CloseIdleConnections()
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		p.ServeHTTP(httptest.NewRecorder(), newRequest(http.MethodGet, "/hold", "device-a", nil))
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("first stream did not reach upstream")
	}

	deviceLimited := httptest.NewRecorder()
	p.ServeHTTP(deviceLimited, newRequest(http.MethodGet, "/second", "device-a", nil))
	if deviceLimited.Code != http.StatusTooManyRequests || !strings.Contains(deviceLimited.Body.String(), "device proxy stream limit") {
		t.Fatalf("device limit response status=%d body=%q", deviceLimited.Code, deviceLimited.Body.String())
	}
	serviceLimited := httptest.NewRecorder()
	otherProvider.ServeHTTP(serviceLimited, newRequest(http.MethodGet, "/third", "device-b", nil))
	if serviceLimited.Code != http.StatusServiceUnavailable || !strings.Contains(serviceLimited.Body.String(), "service proxy stream limit") {
		t.Fatalf("service limit response status=%d body=%q", serviceLimited.Code, serviceLimited.Body.String())
	}
	close(release)
	select {
	case <-firstDone:
	case <-time.After(2 * time.Second):
		t.Fatal("active stream did not finish after release")
	}
}

func TestStreamIdleTimeoutAndDefaultLimits(t *testing.T) {
	p, err := New(Config{BaseURL: "https://upstream.example"})
	if err != nil {
		t.Fatal(err)
	}
	if p.transport.ResponseHeaderTimeout != defaultHeaderTimeout || p.dialTimeout != defaultDialTimeout || p.perDeviceStreams != 16 || p.idleTimeout <= 0 || p.globalStreams <= 16 || p.globalLimiter.limit != defaultGlobalStreams {
		t.Fatalf("unexpected defaults: response-header=%s per-device=%d idle=%s global=%d", p.transport.ResponseHeaderTimeout, p.perDeviceStreams, p.idleTimeout, p.globalStreams)
	}
	p.CloseIdleConnections()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(250 * time.Millisecond)
	}))
	defer upstream.Close()
	idleProxy, err := New(Config{BaseURL: upstream.URL, AllowPrivateNetwork: true, StreamIdleTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer idleProxy.CloseIdleConnections()
	start := time.Now()
	w := httptest.NewRecorder()
	idleProxy.ServeHTTP(w, newRequest(http.MethodGet, "/idle", "device-a", nil))
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("idle stream was not cancelled promptly: elapsed=%s", time.Since(start))
	}
	if w.Code != http.StatusOK {
		t.Fatalf("stream response status = %d, want upstream status 200", w.Code)
	}
}

func TestRequestPathRejectsTraversal(t *testing.T) {
	for _, value := range []string{"/../secret", "/a/../secret", "/%2e%2e/secret"} {
		request := httptest.NewRequest(http.MethodGet, value, nil)
		if _, err := normalizedPath(request.URL); err == nil {
			t.Errorf("normalizedPath(%q) accepted traversal", value)
		}
	}
}

type discardWriter struct {
	header  http.Header
	status  int
	written int64
}

func (w *discardWriter) Header() http.Header    { return w.header }
func (w *discardWriter) WriteHeader(status int) { w.status = status }
func (w *discardWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.written += int64(len(p))
	return len(p), nil
}
func (w *discardWriter) Flush() {}

type repeatReader struct {
	remaining int64
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < int(n); i++ {
		p[i] = 'b'
	}
	r.remaining -= n
	return int(n), nil
}
