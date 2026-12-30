// Package admin owns a distinct TLS listener; it never starts a plaintext HTTP server.
package admin

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"
)

const DefaultListenAddr = "127.0.0.1:8443"
const DefaultOrigin = "https://127.0.0.1:8443"

var ErrTLSRequired = errors.New("admin HTTPS requires a server certificate")

// Config is independent of the business listener. Origin is the canonical browser origin;
// forwarded headers are never trusted to choose it. Explicit remote addresses require opt-in.
type Config struct {
	Addr        string
	Origin      string
	TLSConfig   *tls.Config
	AllowRemote bool
}

func (c Config) normalized() Config {
	if c.Addr == "" {
		c.Addr = DefaultListenAddr
	}
	if c.Origin == "" {
		c.Origin = "https://" + c.Addr
	}
	return c
}
func canonicalOrigin(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.Opaque == ""
}
func (c Config) Validate() error {
	c = c.normalized()
	host, _, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return errors.New("invalid admin listen address")
	}
	ip := net.ParseIP(host)
	if !c.AllowRemote && (ip == nil || !ip.IsLoopback()) {
		return errors.New("remote admin listener requires explicit opt-in")
	}
	if !canonicalOrigin(c.Origin) {
		return errors.New("invalid admin HTTPS origin")
	}
	if c.TLSConfig == nil || (len(c.TLSConfig.Certificates) == 0 && c.TLSConfig.GetCertificate == nil) {
		return ErrTLSRequired
	}
	return nil
}

// Server exposes only ServeTLS. The underlying HTTP server cannot be used for plaintext serving.
type Server struct{ server *http.Server }

func NewServer(c Config, h http.Handler) (*Server, error) {
	c = c.normalized()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if h == nil {
		return nil, errors.New("admin handler required")
	}
	tc := c.TLSConfig.Clone()
	tc.MinVersion = tls.VersionTLS13
	tc.MaxVersion = tls.VersionTLS13
	// Alternate TLS configs could weaken this boundary; certificate rotation uses GetCertificate.
	tc.GetConfigForClient = nil
	tc.NextProtos = []string{"http/1.1"}
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Error(w, "HTTPS required", http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		h.ServeHTTP(w, r)
	})
	return &Server{server: &http.Server{ErrorLog: log.New(io.Discard, "", 0), Addr: c.Addr, Handler: guarded, TLSConfig: tc, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}}, nil
}
func (s *Server) Addr() string           { return s.server.Addr }
func (s *Server) TLSConfig() *tls.Config { return s.server.TLSConfig.Clone() }

// ServeTLS wraps an exclusively owned listener with TLS; callers must not share it with tunnels.
func (s *Server) ServeTLS(l net.Listener) error { return s.server.ServeTLS(l, "", "") }
func (s *Server) Close() error                  { return s.server.Close() }
