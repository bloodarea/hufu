// OCI registry authentication for the local bridge.
//
// A distribution client does not send the configured credential on its first
// request. It calls GET /v2/, receives a 401 carrying a Bearer challenge, asks
// the challenge's realm for a token, and only then sends `Authorization: Bearer`.
// The bridge therefore has to speak that protocol for any standard OCI tool to
// work against it, rather than requiring the tool to accept a header it cannot
// send.
//
// The bridge token is the bridge's own loopback capability, re-issued through
// the token endpoint. It grants nothing on its own: the server still authorizes
// every forwarded request and injects the real upstream credential. That keeps
// the challenge protocol standard without giving the client any upstream secret.
package bridge

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// tokenLifetime is what the bridge advertises for its local token. It bounds how
// long a client may reuse one capability, not how long the server will authorize:
// the loopback capability is revoked when the bridge closes.
const tokenLifetime = 300

// tokenPath is the realm the bridge advertises in its challenge. It is fixed so
// the challenge string stays a constant, which keeps the response free of any
// per-request secret.
const tokenPath = "/token"

// tokenResponse is the OCI token endpoint's reply. Both `token` and
// `access_token` are emitted because clients disagree on which one they read.
type tokenResponse struct {
	Token       string `json:"token"`
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	IssuedAt    string `json:"issued_at"`
}

// serveOCIAuth answers the two unauthenticated endpoints a distribution client
// probes before it can present a credential. It reports whether it handled the
// request so the caller can fall through to normal forwarding.
func (b *Bridge) serveOCIAuth(w http.ResponseWriter, r *http.Request, upstreamPath string) bool {
	if b.driver != "oci" {
		return false
	}
	switch upstreamPath {
	case "/v2/", "/v2":
		// The version check is the client's entry point. Without a credential it
		// must fail with a challenge that names this bridge as the token service.
		if b.hasCapability(r) {
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
			return true
		}
		b.writeChallenge(w, r)
		return true
	case tokenPath:
		b.serveToken(w, r)
		return true
	}
	return false
}

// writeChallenge emits the Bearer challenge a client follows to the token
// endpoint. The realm is this bridge, never the upstream registry: the client
// must not learn the upstream token service or contact it directly.
func (b *Bridge) writeChallenge(w http.ResponseWriter, r *http.Request) {
	realm := "http://" + r.Host + tokenPath
	challenge := `Bearer realm="` + realm + `",service="hufu"`
	if scope := r.URL.Query().Get("scope"); scope != "" {
		// Echoing a client-supplied scope here would let it claim an arbitrary
		// repository in the challenge; the server authorizes the path instead.
		challenge += `,scope="` + sanitizeScope(scope) + `"`
	}
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.Header().Set("WWW-Authenticate", challenge)
	b.stats.denied.Add(1)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// sanitizeScope keeps only characters the distribution grammar uses, so a scope
// echoed into a challenge header cannot inject a new challenge parameter.
func sanitizeScope(scope string) string {
	var out strings.Builder
	for _, ch := range scope {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z',
			ch >= '0' && ch <= '9', ch == '-', ch == '_', ch == '/', ch == '.', ch == ':':
			out.WriteRune(ch)
		}
		if out.Len() > 512 {
			break
		}
	}
	return out.String()
}

// serveToken exchanges the bridge capability for a token the client can present
// as a Bearer header. The capability arrives as the Basic password, which is the
// channel every OCI client already implements for `login`.
func (b *Bridge) serveToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !b.hasCapability(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="hufu-bridge"`)
		b.stats.denied.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// The token is the capability itself. It authorizes nothing beyond the
	// bridge; the server still authorizes each forwarded path.
	token := b.CapabilitySegment()
	token = strings.TrimPrefix(token, "/c/")
	if token == "" {
		http.Error(w, "bridge closed", http.StatusGone)
		return
	}
	payload := tokenResponse{
		Token:       token,
		AccessToken: token,
		ExpiresIn:   tokenLifetime,
		IssuedAt:    time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

// basicCapability extracts the capability presented as a Basic password. It is
// read without decoding into a loggable value: only an equality check follows.
func basicCapability(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if len(header) < 7 || !strings.EqualFold(header[:6], "Basic ") {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[6:]))
	if err != nil {
		return "", false
	}
	defer clear(raw)
	_, password, ok := strings.Cut(string(raw), ":")
	if !ok || password == "" {
		return "", false
	}
	return password, true
}

// matchesCapability compares a presented value with the bridge capability in
// constant time. A short candidate cannot match a 256-bit capability.
func (b *Bridge) matchesCapability(candidate string) bool {
	if candidate == "" {
		return false
	}
	b.capMu.RLock()
	defer b.capMu.RUnlock()
	select {
	case <-b.closed:
		return false
	default:
	}
	var fixed [32]byte
	decoded, err := base64.RawURLEncoding.DecodeString(candidate)
	if err != nil || len(decoded) != len(fixed) {
		clear(decoded)
		return false
	}
	copy(fixed[:], decoded)
	clear(decoded)
	matched := subtle.ConstantTimeCompare(fixed[:], b.cap[:])
	clear(fixed[:])
	return matched == 1
}
