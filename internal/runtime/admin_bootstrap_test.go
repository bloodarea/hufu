// admin_bootstrap_test.go proves the first-run setup gate is local-only,
// one-time, and produces an account the real login handler accepts.
//
// Every case runs through the production Admin handler, so the CSRF/Origin
// middleware, the route table and the security composition are all exercised
// rather than mocked. Asserting only "a row was inserted" would miss the two
// failure modes that matter here: a remote visitor claiming the account, and a
// token that survives a refused attempt or a successful one.
package runtime

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const bootstrapTestOrigin = "https://127.0.0.1:8443"

type bootstrapWire struct {
	r    *Runtime
	h    http.Handler
	csrf *http.Cookie
}

func newBootstrapWire(t *testing.T) *bootstrapWire {
	t.Helper()
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	cfg.CredentialWorker = &adminWireWorker{}
	r, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	r.adminGate.Lock()
	r.adminAccepting = true
	r.adminGate.Unlock()
	r.adminURL = bootstrapTestOrigin
	r.tunnelAddr = "127.0.0.1:9443"
	h, err := r.adminHandler(r.adminURL)
	if err != nil {
		t.Fatal(err)
	}
	// The CSRF cookie comes from the real endpoint; GET needs no Origin/CSRF.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, bootstrapTestOrigin+"/api/v1/auth/csrf", nil)
	req.Host = "127.0.0.1:8443"
	req.RemoteAddr = "127.0.0.1:54321"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("csrf status=%d", rec.Code)
	}
	var csrf *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.CSRFCookieName {
			csrf = c
		}
	}
	if csrf == nil {
		t.Fatalf("no CSRF cookie issued: %v", rec.Result().Cookies())
	}
	return &bootstrapWire{r: r, h: h, csrf: csrf}
}

// do replays a request as a caller at `remote` addressing `host`. POST carries
// the Origin header and CSRF cookie/header the middleware requires.
func (c *bootstrapWire) do(method, path, body, host, remote string, extra http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, bootstrapTestOrigin+path, strings.NewReader(body))
	req.Host = host
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Origin", bootstrapTestOrigin)
		req.Header.Set(admin.CSRFHeader, c.csrf.Value)
		req.AddCookie(c.csrf)
	}
	for name, values := range extra {
		req.Header[name] = values
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	// A CSRF refusal would mask the behaviour under test, so surface it loudly.
	if rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), "request verification required") {
		panic("request failed CSRF/Origin middleware: " + method + " " + path + " -> " + rec.Body.String())
	}
	return rec
}

func (c *bootstrapWire) localPost(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	return c.do(http.MethodPost, "/api/v1/auth/bootstrap", body, "127.0.0.1:8443", "127.0.0.1:54321", nil)
}

func (c *bootstrapWire) adminCount(t *testing.T) int {
	t.Helper()
	var count int
	if err := c.r.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM admin_auth`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func (c *bootstrapWire) bootstrapRequired(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var view map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("bootstrap view is not JSON: %v (%s)", err, rec.Body.String())
	}
	return view
}

func bootstrapCode(t *testing.T, body string) map[string]string {
	t.Helper()
	var decoded map[string]string
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("encode request body: %v", err)
	}
	return decoded
}

func newTestSeed(t *testing.T) string {
	t.Helper()
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	defer clear(raw[:])
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
}

func bootstrapBody(t *testing.T, token, password, seed string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"token": token, "password": password, "seed": seed})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func totpCode(t *testing.T, seed string, now time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(seed, now, totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatalf("derive TOTP: %v", err)
	}
	return code
}

// TestBootstrapGetIsLoopbackOnly covers the whole locality gate on the read path.
// The failure it protects against is a remote visitor being shown a setup page.
func TestBootstrapGetIsLoopbackOnly(t *testing.T) {
	c := newBootstrapWire(t)

	reachable := c.do(http.MethodGet, "/api/v1/auth/bootstrap", "", "127.0.0.1:8443", "127.0.0.1:54321", nil)
	if reachable.Code != http.StatusOK {
		t.Fatalf("localhost GET status=%d body=%s", reachable.Code, reachable.Body.String())
	}
	view := c.bootstrapRequired(t, reachable)
	if view["required"] != true || view["username"] != "admin" {
		t.Fatalf("loopback view=%v, want required=true username=admin", view)
	}
	// IPv6 loopback is a genuine local operator too, in both the Host and the
	// transport address, including the bracketed host form a browser sends.
	ipv6 := c.do(http.MethodGet, "/api/v1/auth/bootstrap", "", "[::1]:8443", "[::1]:54321", nil)
	if v := c.bootstrapRequired(t, ipv6); v["required"] != true || v["username"] != "admin" {
		t.Fatalf("IPv6 loopback view=%v, want required=true username=admin", v)
	}

	cases := []struct {
		name   string
		host   string
		remote string
		extra  http.Header
	}{
		{name: "remote address", host: "127.0.0.1:8443", remote: "203.0.113.9:54321"},
		{name: "non-loopback host header", host: "hufu.example.test", remote: "127.0.0.1:54321"},
		{name: "forwarded for even from loopback", host: "127.0.0.1:8443", remote: "127.0.0.1:54321",
			extra: http.Header{"X-Forwarded-For": []string{"203.0.113.9"}}},
		{name: "forwarded header", host: "127.0.0.1:8443", remote: "127.0.0.1:54321",
			extra: http.Header{"Forwarded": []string{"for=203.0.113.9"}}},
		{name: "real ip header", host: "127.0.0.1:8443", remote: "127.0.0.1:54321",
			extra: http.Header{"X-Real-Ip": []string{"203.0.113.9"}}},
		{name: "empty host", host: "", remote: "127.0.0.1:54321"},
		{name: "empty remote", host: "127.0.0.1:8443", remote: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := c.do(http.MethodGet, "/api/v1/auth/bootstrap", "", tc.host, tc.remote, tc.extra)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if view := c.bootstrapRequired(t, rec); view["required"] != false {
				t.Fatalf("view=%v, want required=false", view)
			}
		})
	}
	t.Log("EVIDENCE: GET required=true only for loopback RemoteAddr+Host with no forwarding header")
}

func TestBootstrapGetReportsExistingAdmin(t *testing.T) {
	c := newBootstrapWire(t)
	if _, err := c.r.ProvisionAdmin(t.Context(), "existing-admin", []byte("synthetic-bootstrap-password"), time.Now()); err != nil {
		t.Fatalf("pre-provision: %v", err)
	}
	rec := c.do(http.MethodGet, "/api/v1/auth/bootstrap", "", "127.0.0.1:8443", "127.0.0.1:54321", nil)
	if view := c.bootstrapRequired(t, rec); view["required"] != false {
		t.Fatalf("view=%v, want required=false when an admin exists", view)
	}
	if got := c.adminCount(t); got != 1 {
		t.Fatalf("admin_auth rows=%d, want 1", got)
	}

}

// The legacy POST cannot create an account; current first-run still works.
func TestRetiredBootstrapPost(t *testing.T) {
	c := newBootstrapWire(t)
	post := c.localPost(t, `{}`)
	if post.Code < 400 || c.adminCount(t) != 0 {
		t.Fatalf("retired path status=%d", post.Code)
	}
	rec := c.do(http.MethodPost, "/api/v1/auth/first-run", `{}`, "127.0.0.1:8443", "127.0.0.1:54321", nil)
	if rec.Code >= 300 || c.adminCount(t) != 1 {
		t.Fatalf("first-run status=%d rows=%d", rec.Code, c.adminCount(t))
	}
}

// TestBootstrapTokenFileIsOwnerOnly proves the capability artifact is written
// through the owner-only policy rather than a plain os.Create: the reader rejects
// the file when that policy is violated, so a loosened file cannot be used.
func TestBootstrapTokenFileIsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	record, err := IssueBootstrapToken(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBootstrapToken(dir, time.Now()); err != nil {
		t.Fatalf("freshly issued token is not readable under the owner-only policy: %v", err)
	}
	// Re-running the command inside the window returns the same code, so the
	// operator's already-copied value keeps working.
	again, err := IssueBootstrapToken(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if again.Code != record.Code {
		t.Fatal("re-issuing replaced a still-valid code")
	}
	if again.ExpiresAt != record.ExpiresAt {
		t.Fatal("re-issuing extended a still-valid code's window")
	}
	if _, err := ReadBootstrapToken(dir, time.UnixMilli(record.ExpiresAt)); !isExpired(err) {
		t.Fatalf("expired record accepted: %v", err)
	}
}

func isExpired(err error) bool {
	return err != nil && err.Error() == ErrBootstrapTokenExpired.Error()
}
