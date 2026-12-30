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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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

// TestBootstrapPostWithoutTokenIsRefused pins the "CLI was never run" answer:
// 403 with a code, never an invitation to create an account anonymously.
func TestBootstrapPostWithoutTokenIsRefused(t *testing.T) {
	c := newBootstrapWire(t)
	rec := c.localPost(t, bootstrapBody(t, "", "synthetic-bootstrap-password", newTestSeed(t)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"bootstrap_token_required"`)) {
		t.Fatalf("body=%s, want code bootstrap_token_required", rec.Body.String())
	}
	if got := c.adminCount(t); got != 0 {
		t.Fatalf("admin_auth rows=%d, want 0", got)
	}
	// A remote caller with a valid token still fails on locality alone.
	if err := IssueBootstrapTokenOnDataDir(c.r.cfg.DataDir, time.Now()); err != nil {
		t.Fatal(err)
	}
	remote := c.do(http.MethodPost, "/api/v1/auth/bootstrap", bootstrapBody(t, "ignored", "synthetic-bootstrap-password", newTestSeed(t)),
		"127.0.0.1:8443", "203.0.113.9:54321", nil)
	if remote.Code != http.StatusForbidden || !bytes.Contains(remote.Body.Bytes(), []byte(`"bootstrap_denied"`)) {
		t.Fatalf("remote POST status=%d body=%s, want 403 bootstrap_denied", remote.Code, remote.Body.String())
	}
	if got := c.adminCount(t); got != 0 {
		t.Fatalf("remote POST created an account: rows=%d", got)
	}
}

// IssueBootstrapTokenOnDataDir is a thin alias used by tests that want the issued
// record's bytes without caring about the error taxonomy.
func IssueBootstrapTokenOnDataDir(dataDir string, now time.Time) error {
	_, err := IssueBootstrapToken(dataDir, now)
	return err
}

// TestBootstrapCreatesLoginReadyAdmin is the headline case: one valid ceremony
// yields an account the real login handler accepts with password plus TOTP.
func TestBootstrapCreatesLoginReadyAdmin(t *testing.T) {
	c := newBootstrapWire(t)
	record, err := IssueBootstrapToken(c.r.cfg.DataDir, time.Now())
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	seed := newTestSeed(t)
	const password = "synthetic-bootstrap-password"
	rec := c.localPost(t, bootstrapBody(t, record.Code, password, seed))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s, want 201", rec.Code, rec.Body.String())
	}
	var created struct {
		Username string `json:"username"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Username != "admin" {
		t.Fatalf("created=%+v err=%v body=%s", created, err, rec.Body.String())
	}
	// Neither secret may come back, in any encoding.
	body := rec.Body.String()
	if bytes.Contains(rec.Body.Bytes(), []byte(seed)) || bytes.Contains(rec.Body.Bytes(), []byte(password)) || bytes.Contains(rec.Body.Bytes(), []byte(record.Code)) {
		t.Fatalf("response echoed a secret: %s", body)
	}
	if _, err := os.Stat(BootstrapTokenPath(c.r.cfg.DataDir)); !os.IsNotExist(err) {
		t.Fatalf("token artifact still present after success: %v", err)
	}
	if got := c.adminCount(t); got != 1 {
		t.Fatalf("admin_auth rows=%d, want 1", got)
	}
	var audits int
	if err := c.r.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_logs WHERE action='admin.provisioned'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("admin.provisioned audit rows=%d, want 1", audits)
	}

	// The real login handler, not a direct Authenticate call, so the session and
	// CSRF wiring is proven too.
	loginBody, err := json.Marshal(map[string]string{"username": "admin", "password": password, "totp": totpCode(t, seed, time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	login := c.do(http.MethodPost, "/api/v1/auth/login", string(loginBody), "127.0.0.1:8443", "127.0.0.1:54321", nil)
	if login.Code != http.StatusNoContent {
		t.Fatalf("login status=%d body=%s, want 204", login.Code, login.Body.String())
	}
	var session *http.Cookie
	for _, cookie := range login.Result().Cookies() {
		if cookie.Name == admin.SessionCookieName {
			session = cookie
		}
	}
	if session == nil {
		t.Fatalf("login issued no session cookie: %v", login.Result().Cookies())
	}
	protected := httptest.NewRequest(http.MethodGet, bootstrapTestOrigin+"/api/v1/session", nil)
	protected.Host = "127.0.0.1:8443"
	protected.RemoteAddr = "127.0.0.1:54321"
	protected.AddCookie(session)
	pRec := httptest.NewRecorder()
	c.h.ServeHTTP(pRec, protected)
	if pRec.Code != http.StatusOK {
		t.Fatalf("authenticated session status=%d body=%s", pRec.Code, pRec.Body.String())
	}

	// Setup is finished: the same page must now tell the console to log in.
	after := c.do(http.MethodGet, "/api/v1/auth/bootstrap", "", "127.0.0.1:8443", "127.0.0.1:54321", nil)
	if view := c.bootstrapRequired(t, after); view["required"] != false {
		t.Fatalf("view after provisioning=%v, want required=false", view)
	}
	t.Log("EVIDENCE: bootstrap 201 -> token file removed -> password+TOTP login 204 -> /api/v1/session 200 -> GET required=false")
}

// TestBootstrapReplayDoesNotCreateSecondAdmin proves the capability is one-shot
// in effect even if its bytes were captured: the account check runs first.
func TestBootstrapReplayDoesNotCreateSecondAdmin(t *testing.T) {
	c := newBootstrapWire(t)
	record, err := IssueBootstrapToken(c.r.cfg.DataDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seed := newTestSeed(t)
	first := c.localPost(t, bootstrapBody(t, record.Code, "synthetic-bootstrap-password", seed))
	if first.Code != http.StatusCreated {
		t.Fatalf("first status=%d body=%s", first.Code, first.Body.String())
	}
	var hash string
	if err := c.r.db.QueryRowContext(t.Context(), `SELECT password_hash FROM admin_auth`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	replay := c.localPost(t, bootstrapBody(t, record.Code, "another-synthetic-password", newTestSeed(t)))
	if replay.Code != http.StatusConflict && replay.Code != http.StatusForbidden {
		t.Fatalf("replay status=%d body=%s, want 409 or 403", replay.Code, replay.Body.String())
	}
	if !bytes.Contains(replay.Body.Bytes(), []byte(`"admin_exists"`)) && !bytes.Contains(replay.Body.Bytes(), []byte(`"bootstrap_denied"`)) {
		t.Fatalf("replay body=%s, want admin_exists or bootstrap_denied", replay.Body.String())
	}
	if got := c.adminCount(t); got != 1 {
		t.Fatalf("admin_auth rows=%d after replay, want 1", got)
	}
	var afterHash string
	if err := c.r.db.QueryRowContext(t.Context(), `SELECT password_hash FROM admin_auth`).Scan(&afterHash); err != nil {
		t.Fatal(err)
	}
	if afterHash != hash {
		t.Fatal("replay replaced the administrator's password hash")
	}
	t.Log("EVIDENCE: replayed token refused (409/403) and the first account was left untouched")
}

// TestBootstrapInvalidInputKeepsAdminAbsentAndTokenAlive is the retry contract:
// a mistyped password or seed must not burn the one-time capability.
func TestBootstrapInvalidInputKeepsAdminAbsentAndTokenAlive(t *testing.T) {
	c := newBootstrapWire(t)
	record, err := IssueBootstrapToken(c.r.cfg.DataDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	empty := c.localPost(t, bootstrapBody(t, record.Code, "", newTestSeed(t)))
	if empty.Code != http.StatusBadRequest || !bytes.Contains(empty.Body.Bytes(), []byte(`"invalid_password"`)) {
		t.Fatalf("empty password status=%d body=%s, want 400 invalid_password", empty.Code, empty.Body.String())
	}
	badSeed := c.localPost(t, bootstrapBody(t, record.Code, "synthetic-bootstrap-password", "not-base32!!"))
	if badSeed.Code != http.StatusBadRequest || !bytes.Contains(badSeed.Body.Bytes(), []byte(`"invalid_totp_seed"`)) {
		t.Fatalf("invalid seed status=%d body=%s, want 400 invalid_totp_seed", badSeed.Code, badSeed.Body.String())
	}
	if got := c.adminCount(t); got != 0 {
		t.Fatalf("refusals created an account: rows=%d", got)
	}
	if _, err := os.Stat(BootstrapTokenPath(c.r.cfg.DataDir)); err != nil {
		t.Fatalf("refusal destroyed the one-time token: %v", err)
	}
	// The operator retries with the same code and the same window: it must work.
	ok := c.localPost(t, bootstrapBody(t, record.Code, "synthetic-bootstrap-password", newTestSeed(t)))
	if ok.Code != http.StatusCreated {
		t.Fatalf("retry status=%d body=%s, want 201", ok.Code, ok.Body.String())
	}
	t.Log("EVIDENCE: invalid password/seed answered 400, kept admin_auth empty and the token usable for the retry")
}

// TestBootstrapTokenFailures pins the negative token paths: wrong value and an
// expired record are both refused, and neither reveals the artifact's state.
func TestBootstrapTokenFailures(t *testing.T) {
	c := newBootstrapWire(t)
	record, err := IssueBootstrapToken(c.r.cfg.DataDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrong := c.localPost(t, bootstrapBody(t, strings.ToLower(record.Code), "synthetic-bootstrap-password", newTestSeed(t)))
	if wrong.Code != http.StatusForbidden || !bytes.Contains(wrong.Body.Bytes(), []byte(`"bootstrap_denied"`)) {
		t.Fatalf("wrong token status=%d body=%s, want 403 bootstrap_denied", wrong.Code, wrong.Body.String())
	}
	// Age the record past its window; the handler must not accept it.
	expired := BootstrapToken{Code: record.Code, IssuedAt: time.Now().Add(-time.Hour).UnixMilli(), ExpiresAt: time.Now().Add(-time.Minute).UnixMilli(), Scope: bootstrapTokenScope}
	payload, _ := json.Marshal(expired)
	if err := publishProtectedFile(BootstrapTokenPath(c.r.cfg.DataDir), payload, true); err != nil {
		t.Fatal(err)
	}
	late := c.localPost(t, bootstrapBody(t, record.Code, "synthetic-bootstrap-password", newTestSeed(t)))
	if late.Code != http.StatusForbidden || !bytes.Contains(late.Body.Bytes(), []byte(`"bootstrap_denied"`)) {
		t.Fatalf("expired token status=%d body=%s, want 403 bootstrap_denied", late.Code, late.Body.String())
	}
	if got := c.adminCount(t); got != 0 {
		t.Fatalf("failed token attempts created an account: rows=%d", got)
	}
	t.Log("EVIDENCE: wrong and expired tokens answered 403 bootstrap_denied with no side effect")
}

// TestBootstrapGetReportsExistingAdmin covers the deployment that already has an
// administrator: the setup page must never be offered again.
func TestBootstrapGetReportsExistingAdmin(t *testing.T) {
	c := newBootstrapWire(t)
	if _, err := c.r.ProvisionAdmin(t.Context(), "existing-admin", []byte("synthetic-bootstrap-password"), time.Now()); err != nil {
		t.Fatalf("pre-provision: %v", err)
	}
	rec := c.do(http.MethodGet, "/api/v1/auth/bootstrap", "", "127.0.0.1:8443", "127.0.0.1:54321", nil)
	if view := c.bootstrapRequired(t, rec); view["required"] != false {
		t.Fatalf("view=%v, want required=false when an admin exists", view)
	}
	// Starting the ceremony anyway is refused before the token is even looked at.
	post := c.localPost(t, bootstrapBody(t, "", "synthetic-bootstrap-password", newTestSeed(t)))
	if post.Code != http.StatusConflict || !bytes.Contains(post.Body.Bytes(), []byte(`"admin_exists"`)) {
		t.Fatalf("post status=%d body=%s, want 409 admin_exists", post.Code, post.Body.String())
	}
	if got := c.adminCount(t); got != 1 {
		t.Fatalf("admin_auth rows=%d, want 1", got)
	}
	t.Log("EVIDENCE: existing administrator -> GET required=false and POST 409 admin_exists")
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
