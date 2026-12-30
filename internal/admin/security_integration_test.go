// Security integration tests run the admin authentication flow over TLS, covering Argon2id/TOTP, lockout persistence, CSRF, step-up, route denial, and response redaction; generated secrets stay in ephemeral test fixtures.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

type testDecryptor struct{ secret []byte }

func (d testDecryptor) DecryptTOTP(context.Context, AdminRecord) ([]byte, error) {
	return append([]byte(nil), d.secret...), nil
}
func generated(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	return b
}
func TestArgon2idAndTOTPRequired(t *testing.T) {
	password := generated(t)
	encoded, e := HashPassword(password)
	if e != nil {
		t.Fatal(e)
	}
	second, e := HashPassword(password)
	if e != nil || encoded == second {
		t.Fatal("password salts must be unique")
	}
	verifier := Argon2idVerifier{}
	if e = verifier.VerifyPassword(t.Context(), encoded, password); e != nil {
		t.Fatal(e)
	}
	if e = verifier.VerifyPassword(t.Context(), encoded, generated(t)); e == nil {
		t.Fatal("wrong password accepted")
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=8192,t=1,p=1$abc$abc", "$argon2id$v=19$m=999999999,t=1,p=1$abc$abc", "$argon2id$v=19$m=8192,t=0,p=0$abc$abc", "$argon2id$v=16$m=8192,t=1,p=1$abc$abc"} {
		if verifier.VerifyPassword(t.Context(), bad, password) == nil {
			t.Fatal("malformed hash accepted")
		}
	}
	clk := &fakeClock{t: time.Now().UTC()}
	secret := []byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(generated(t)))
	otp, e := totp.GenerateCode(string(secret), clk.t)
	if e != nil {
		t.Fatal(e)
	}
	st := &fakeAdminStore{record: AdminRecord{Username: "admin", PasswordHash: encoded, TOTPSecretCiphertext: generated(t)}}
	a := &Authenticator{Store: st, Passwords: verifier, TOTP: EncryptedTOTPVerifier{Decryptor: testDecryptor{secret}}, Clock: clk}
	if a.Authenticate(t.Context(), "admin", password, "invalid", "127.0.0.1:1") == nil {
		t.Fatal("TOTP bypass")
	}
	if a.Authenticate(t.Context(), "admin", generated(t), otp, "127.0.0.1:1") == nil {
		t.Fatal("password bypass")
	}
	if e = a.Authenticate(t.Context(), "admin", password, otp, "127.0.0.1:1"); e != nil {
		t.Fatal(e)
	}
	if (EncryptedTOTPVerifier{}).VerifyTOTP(t.Context(), st.record, otp, clk.t) == nil {
		t.Fatal("missing decryptor accepted")
	}
}
func TestLockoutExponentialAccountIPAndPersistence(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	st := &fakeAdminStore{record: AdminRecord{Username: "admin"}}
	a := &Authenticator{Store: st, Passwords: passVerifier{}, TOTP: totpVerifier{true}, Clock: clk, FailureThreshold: 2, BaseLock: time.Second}
	_ = a.Authenticate(t.Context(), "admin", nil, "", "127.0.0.1:1")
	_ = a.Authenticate(t.Context(), "admin", nil, "", "127.0.0.2:1")
	if !st.lock.IsZero() {
		t.Fatal("independent IP pairs must not share failure count")
	}
	_ = a.Authenticate(t.Context(), "admin", nil, "", "127.0.0.1:2")
	if st.lock.Sub(clk.t) != time.Second {
		t.Fatal("first lock duration")
	}
	restarted := &Authenticator{Store: st, Passwords: passVerifier{true}, TOTP: totpVerifier{true}, Clock: clk}
	if !errors.Is(restarted.Authenticate(t.Context(), "admin", nil, "", "127.0.0.3:1"), ErrLocked) {
		t.Fatal("persisted account lock lost across restart/IP")
	}
	clk.t = st.lock
	_ = a.Authenticate(t.Context(), "admin", nil, "", "127.0.0.1:3")
	if st.lock.Sub(clk.t) != 2*time.Second {
		t.Fatal("second lock must double")
	}
	clk.t = st.lock
	a.Passwords = passVerifier{true}
	if e := a.Authenticate(t.Context(), "admin", nil, "123456", "127.0.0.1:3"); e != nil {
		t.Fatal(e)
	}
	if !st.lock.IsZero() {
		t.Fatal("successful unlock did not clear locked_until")
	}
}
func TestEveryMutationRequiresOriginCookieAndHeader(t *testing.T) {
	token, _ := randomValue()
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, tc := range []struct {
			name, origin, ref, header, cookie string
			want                              int
		}{
			{"valid", DefaultOrigin, "", token, token, 204},
			{"referer", "", DefaultOrigin + "/console", token, token, 204},
			{"missing-origin", "", "", token, token, 403},
			{"bad-origin", DefaultOrigin + ".evil", "", token, token, 403},
			{"origin-not-overridden", "https://evil.example", DefaultOrigin + "/console", token, token, 403},
			{"bad-referer", DefaultOrigin, "https://evil.example/", token, token, 403},
			{"missing-header", DefaultOrigin, "", "", token, 403},
			{"missing-cookie", DefaultOrigin, "", token, "", 403},
			{"mismatch", DefaultOrigin, "", token, strings.Repeat("b", 43), 403},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				r := httptest.NewRequest(method, DefaultOrigin+"/", nil)
				if tc.origin != "" {
					r.Header.Set("Origin", tc.origin)
				}
				if tc.ref != "" {
					r.Header.Set("Referer", tc.ref)
				}
				if tc.header != "" {
					r.Header.Set(CSRFHeader, tc.header)
				}
				if tc.cookie != "" {
					r.AddCookie(CSRFCookie(tc.cookie))
				}
				h := CSRF(DefaultOrigin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.want {
					t.Fatalf("code=%d", w.Code)
				}
			})
		}
	}
}
func securityFixture(t *testing.T) (Security, *fakeClock) {
	t.Helper()
	clock := &fakeClock{t: time.Now()}
	sessions := NewMemorySessions()
	sessions.Clock = clock
	st := &fakeAdminStore{record: AdminRecord{Username: "admin"}}
	return Security{Origin: DefaultOrigin, Auth: &Authenticator{Store: st, Passwords: passVerifier{true}, TOTP: totpVerifier{true}, Clock: clock}, Sessions: sessions, Clock: clock}, clock
}
func TestLoginSessionPasswordStepUpAndLogout(t *testing.T) {
	security, clock := securityFixture(t)
	handler, e := security.Handler(map[string]http.Handler{"PUT /api/v1/kill-switch": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })})
	if e != nil {
		t.Fatal(e)
	}
	request := func(method, path, body, csrf string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, DefaultOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", DefaultOrigin)
		r.Header.Set(CSRFHeader, csrf)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	bootstrap := request("GET", "/api/v1/auth/csrf", "", "")
	if bootstrap.Code != 204 || len(bootstrap.Result().Cookies()) != 1 {
		t.Fatal("CSRF bootstrap failed")
	}
	anonymous := bootstrap.Result().Cookies()[0]
	response := request("POST", "/api/v1/auth/login", `{"username":"admin","password":"synthetic-input","totp":"123456"}`, anonymous.Value, anonymous)
	if response.Code != 204 {
		t.Fatalf("login code=%d", response.Code)
	}
	var session, csrf *http.Cookie
	for _, c := range response.Result().Cookies() {
		if c.Name == SessionCookieName {
			session = c
		}
		if c.Name == CSRFCookieName {
			csrf = c
		}
	}
	if session == nil || csrf == nil || session.Value == csrf.Value || csrf.Value == anonymous.Value {
		t.Fatal("opaque session and CSRF must rotate independently")
	}
	if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode || session.Domain != "" || session.Path != "/" {
		t.Fatal("cookie attributes")
	}
	remaining := func() int64 {
		t.Helper()
		w := request("GET", "/api/v1/session", "", "", session)
		var view struct {
			Remaining int64 `json:"stepUpRemainingMs"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil {
			t.Fatal("session status rejected")
		}
		return view.Remaining
	}
	if remaining() != 0 {
		t.Fatal("a new session must not be password-confirmed")
	}
	if w := request("PUT", "/api/v1/kill-switch", "{}", csrf.Value, session, csrf); w.Code != 403 || w.Header().Get("X-Hufu-Password-Recheck") != "required" {
		t.Fatal("initial login must not automatically grant step-up")
	}
	if w := request("POST", "/api/v1/auth/step-up", `{"password":"synthetic-input"}`, csrf.Value, session, csrf); w.Code != 204 {
		t.Fatalf("recheck=%d", w.Code)
	}
	if remaining() != StepUpWindow.Milliseconds() {
		t.Fatal("server must advertise original window after confirmation")
	}
	clock.t = clock.t.Add(time.Minute)
	if w := request("PUT", "/api/v1/kill-switch", "{}", csrf.Value, session, csrf); w.Code != 204 {
		t.Fatalf("valid step-up=%d", w.Code)
	}
	if remaining() != (StepUpWindow - time.Minute).Milliseconds() {
		t.Fatal("protected writes must not extend the confirmation window")
	}
	clock.t = clock.t.Add(StepUpWindow - time.Minute)
	if remaining() != 0 {
		t.Fatal("confirmation expired but status still advertises reuse")
	}
	if w := request("PUT", "/api/v1/kill-switch", "{}", csrf.Value, session, csrf); w.Code != 403 || w.Header().Get("X-Hufu-Password-Recheck") != "required" {
		t.Fatalf("expired step-up=%d", w.Code)
	}
	other, _ := randomValue()
	if w := request("POST", "/api/v1/auth/logout", "{}", other, session, CSRFCookie(other)); w.Code != 403 {
		t.Fatal("foreign CSRF pair not bound to session")
	}
	if w := request("POST", "/api/v1/auth/passkey/begin", `{"username":"admin"}`, csrf.Value, session, csrf); w.Code != 501 || !strings.Contains(w.Body.String(), "passkey_not_enabled") {
		t.Fatal("unconfigured passkey response")
	}
	if w := request("POST", "/api/v1/auth/logout", "{}", csrf.Value, session, csrf); w.Code != 204 {
		t.Fatal("logout failed")
	}
	if w := request("GET", "/api/v1/session", "", "", session); w.Code != 401 {
		t.Fatal("logged out session still valid")
	}
}
func TestAllRoutesDefaultDenyAndSensitiveWritesRequireStepUp(t *testing.T) {
	handlers := map[string]http.Handler{}
	for _, route := range Routes() {
		handlers[route.Key()] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	}
	sessions := NewMemorySessions()
	h, e := NewRouter(DefaultOrigin, sessions, nil, handlers)
	if e != nil {
		t.Fatal(e)
	}
	for _, route := range Routes() {
		if route.Permission == Public {
			continue
		}
		r := httptest.NewRequest(route.Method, DefaultOrigin+strings.ReplaceAll(route.Path, "{id}", "device-1"), nil)
		csrf, _ := randomValue()
		r.Header.Set("Origin", DefaultOrigin)
		r.Header.Set(CSRFHeader, csrf)
		r.AddCookie(CSRFCookie(csrf))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatalf("anonymous %s=%d", route.Key(), w.Code)
		}
	}
	for _, tc := range []struct{ method, path string }{{"GET", "/unlisted"}, {"HEAD", "/api/v1/session"}, {"TRACE", "/api/v1/providers"}, {"POST", "/api/v1/audit"}, {"GET", "/api/v1/providers//"}, {"GET", "/api/v1/providers/../session"}} {
		r := httptest.NewRequest(tc.method, DefaultOrigin+tc.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 404 && w.Code != 403 {
			t.Fatalf("unlisted %s %s=%d", tc.method, tc.path, w.Code)
		}
	}
	copy := Routes()
	copy[0].Path = "/unlisted"
	if Routes()[0].Path == "/unlisted" {
		t.Fatal("route table externally mutable")
	}
}
func TestGETResponseProjectionsExcludeEverySensitiveKey(t *testing.T) {
	values := []any{ProviderView{ID: "p", Token: "sensitive", Secret: "sensitive", PAT: "sensitive", PrivateKey: "sensitive", Authorization: "sensitive"}, AdminRecord{Username: "admin", PasswordHash: "sensitive", TOTPSecretCiphertext: []byte("sensitive"), PasskeyCredentialJSON: []byte("sensitive")}, Session{Username: "admin"}, AuditEvent{ID: "1", Kind: "changed", Outcome: "allowed"}}
	for _, value := range values {
		b, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		for _, name := range []string{"token", "secret", "pat", "private_key", "authorization", "password", "credential", "sensitive"} {
			if strings.Contains(strings.ToLower(string(b)), name) {
				t.Fatalf("%T leaked forbidden key/material", value)
			}
		}
	}
	typ := reflect.TypeFor[ProviderView]()
	for _, name := range []string{"Token", "Secret", "PAT", "PrivateKey", "Authorization"} {
		field, _ := typ.FieldByName(name)
		if field.Tag.Get("json") != "-" {
			t.Fatal("sensitive field tag")
		}
	}
}
func TestAdminActualTLSAndPlaintextRefusal(t *testing.T) {
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	cert := seed.TLS.Certificates[0]
	seed.Close()
	server, e := NewServer(Config{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("plaintext reached handler")
		}
		w.WriteHeader(204)
	}))
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener) }()
	defer func() { _ = server.Close(); <-done }()
	roots := x509.NewCertPool()
	parsed, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	roots.AddCert(parsed)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, e := client.Get("https://" + listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	_ = response.Body.Close()
	if response.StatusCode != 204 || response.TLS.Version != tls.VersionTLS13 {
		t.Fatal("TLS handshake")
	}
	plain := &http.Client{Timeout: 3 * time.Second}
	response, e = plain.Get("http://" + listener.Addr().String())
	if e == nil {
		_ = response.Body.Close()
		if response.StatusCode < 400 {
			t.Fatal("plaintext request accepted")
		}
	}
	if _, e = NewServer(Config{}, http.NotFoundHandler()); !errors.Is(e, ErrTLSRequired) {
		t.Fatal("missing TLS certificate accepted")
	}
}
