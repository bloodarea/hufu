// password_login_test.go proves the desktop-only passwordless gate and the
// authorization ladder in front of the generated administrator password.
//
// The regression this protects against is the whole point of the feature: a
// passwordless session must never exist on the --web listener, and the sealed
// password must never be readable without a real re-authentication.
package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakePasswordLogin struct {
	enabled  bool
	sealed   bool
	revealed int
	fail     error
	sets     []bool
}

func (f *fakePasswordLogin) Status(context.Context) (PasswordLoginStatus, error) {
	if f.fail != nil {
		return PasswordLoginStatus{}, f.fail
	}
	return PasswordLoginStatus{Enabled: f.enabled, Revealable: f.sealed}, nil
}
func (f *fakePasswordLogin) SetEnabled(_ context.Context, _ string, enabled bool, _ time.Time) error {
	f.sets = append(f.sets, enabled)
	f.enabled = enabled
	return nil
}
func (f *fakePasswordLogin) Reveal(context.Context, string) (Credentials, error) {
	f.revealed++
	if !f.sealed {
		return Credentials{}, ErrUnavailable
	}
	return Credentials{Username: "admin", Password: "synthetic-generated-password", TOTPSeed: "JBSWY3DPEHPK3PXP"}, nil
}

// passwordSecurity builds the same composition the runtime wires, with the
// desktop flag under test. desktopAdmin resolves the provisioned account name.
func passwordSecurity(desktopPasswordless bool, store *fakePasswordLogin) (Security, *fakeClock) {
	clock := &fakeClock{t: time.Now().UTC()}
	sessions := NewMemorySessions()
	sessions.Clock = clock
	return Security{
		Origin: DefaultOrigin,
		Auth: &Authenticator{
			Store:     &fakeAdminStore{record: AdminRecord{Username: "admin"}},
			Passwords: passVerifier{true}, TOTP: totpVerifier{true}, Clock: clock,
		},
		Sessions: sessions, Clock: clock,
		DesktopPasswordless: desktopPasswordless,
		DesktopGrant:        &DesktopGrant{},
		PasswordLogin:       store,
		DesktopAdmin:        func() (string, bool) { return "admin", true },
	}, clock
}

type adminRequest func(method, path, body, csrf string, cookies ...*http.Cookie) *httptest.ResponseRecorder

func requestFunc(h http.Handler, security ...Security) adminRequest {
	return func(method, path, body, csrf string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		if path == "/api/v1/auth/desktop-session" && len(security) == 1 {
			grant := security[0].DesktopGrant.Issue(security[0].nowClock().Now())
			raw, _ := json.Marshal(map[string]string{"capability": grant})
			body = string(raw)
		}
		r := httptest.NewRequest(method, DefaultOrigin+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Origin", DefaultOrigin)
		r.Header.Set(CSRFHeader, csrf)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
}

func sessionCookies(t *testing.T, w *httptest.ResponseRecorder) (*http.Cookie, *http.Cookie) {
	t.Helper()
	var session, csrf *http.Cookie
	for _, c := range w.Result().Cookies() {
		switch c.Name {
		case SessionCookieName:
			session = c
		case CSRFCookieName:
			csrf = c
		}
	}
	return session, csrf
}

// TestDesktopSessionOnlyOnDesktopHost is the hard boundary: the identical
// request succeeds for the native desktop shell and fails for --web.
func TestDesktopSessionOnlyOnDesktopHost(t *testing.T) {
	for _, tc := range []struct {
		name    string
		desktop bool
		enabled bool
		want    int
	}{
		{"desktop/switch-off", true, false, 200},
		{"desktop/switch-on", true, true, 401},
		{"web/switch-off", false, false, 401},
		{"web/switch-on", false, true, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakePasswordLogin{enabled: tc.enabled, sealed: true}
			security, _ := passwordSecurity(tc.desktop, store)
			handler, e := security.Handler(map[string]http.Handler{
				"PUT /api/v1/kill-switch": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }),
			})
			if e != nil {
				t.Fatal(e)
			}
			request := requestFunc(handler, security)
			bootstrap := request("GET", "/api/v1/auth/csrf", "", "")
			if bootstrap.Code != 204 {
				t.Fatal("csrf bootstrap")
			}
			anonymous := bootstrap.Result().Cookies()[0]
			w := request("POST", "/api/v1/auth/desktop-session", "{}", anonymous.Value, anonymous)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
			}
			if tc.want != 200 {
				// Refusals must not hand out a session cookie of any kind.
				if session, _ := sessionCookies(t, w); session != nil {
					t.Fatal("refused desktop session issued a session cookie")
				}
				return
			}
			session, csrf := sessionCookies(t, w)
			if session == nil || csrf == nil {
				t.Fatal("desktop session did not issue cookies")
			}
			var view DesktopSessionView
			if err := json.NewDecoder(w.Body).Decode(&view); err != nil {
				t.Fatal(err)
			}
			if !view.HostIssued || view.Username != "admin" {
				t.Fatalf("unexpected session projection: %+v", view)
			}
			// The host-issued session is NOT a password step-up, so the strongest
			// routes must still refuse it.
			if w := request("PUT", "/api/v1/kill-switch", "{}", csrf.Value, session, csrf); w.Code != 403 {
				t.Fatalf("passwordless session reached a step-up route: %d", w.Code)
			}
		})
	}
}

// TestDesktopSessionRefusedWithoutManager fails closed when the runtime has no
// password-login support wired at all.
func TestDesktopSessionRefusedWithoutManager(t *testing.T) {
	// A runtime that wired desktop mode but no password-login store must refuse
	// the bootstrap rather than fall through to some other session source.
	security, _ := passwordSecurity(true, &fakePasswordLogin{sealed: true})
	security.PasswordLogin = nil
	handler, e := security.Handler(nil)
	if e != nil {
		t.Fatal(e)
	}
	request := requestFunc(handler, security)
	bootstrap := request("GET", "/api/v1/auth/csrf", "", "")
	anonymous := bootstrap.Result().Cookies()[0]
	if w := request("POST", "/api/v1/auth/desktop-session", "{}", anonymous.Value, anonymous); w.Code != 401 {
		t.Fatalf("status=%d", w.Code)
	}
}

// TestRevealAuthorizationLadder walks every caller class the handler must tell
// apart. A regression here means the generated password leaks.
func TestRevealAuthorizationLadder(t *testing.T) {
	store := &fakePasswordLogin{sealed: true}
	security, clock := passwordSecurity(true, store)
	handler, e := security.Handler(nil)
	if e != nil {
		t.Fatal(e)
	}
	request := requestFunc(handler, security)
	bootstrap := request("GET", "/api/v1/auth/csrf", "", "")
	anonymous := bootstrap.Result().Cookies()[0]

	// 1. Anonymous: no session at all.
	if w := request("POST", "/api/v1/auth/password/reveal", "{}", anonymous.Value, anonymous); w.Code != 401 {
		t.Fatalf("anonymous reveal=%d", w.Code)
	}

	// 2. A password-authenticated session without a step-up: refused, because the
	// console must not be able to read the password just by being logged in.
	login := request("POST", "/api/v1/auth/login", `{"username":"admin","password":"synthetic-input","totp":"123456"}`, anonymous.Value, anonymous)
	if login.Code != 204 {
		t.Fatalf("login=%d", login.Code)
	}
	loginSession, loginCSRF := sessionCookies(t, login)
	if w := request("POST", "/api/v1/auth/password/reveal", "{}", loginCSRF.Value, loginSession, loginCSRF); w.Code != 401 {
		t.Fatalf("plain login session revealed the password: %d", w.Code)
	}
	if store.revealed != 0 {
		t.Fatalf("reveal ran without authorization, calls=%d", store.revealed)
	}

	// Build a desktop host session for the remaining cases.
	granted := request("POST", "/api/v1/auth/desktop-session", "{}", anonymous.Value, anonymous)
	session, csrf := sessionCookies(t, granted)
	if session == nil {
		t.Fatal("desktop session missing")
	}

	// 3. Host-issued while the switch is still off: allowed by design.
	if w := request("POST", "/api/v1/auth/password/reveal", "{}", csrf.Value, session, csrf); w.Code != 200 {
		t.Fatalf("host reveal=%d body=%s", w.Code, w.Body.String())
	}
	if store.revealed != 1 {
		t.Fatalf("reveal called %d times", store.revealed)
	}

	// 4. Once password login is on, the host session loses that exemption.
	store.enabled = true
	if w := request("POST", "/api/v1/auth/password/reveal", "{}", csrf.Value, session, csrf); w.Code != 401 {
		t.Fatalf("enabled switch still revealed: %d", w.Code)
	}

	// 5. An explicit password that verifies authorizes the reveal.
	if w := request("POST", "/api/v1/auth/password/reveal", `{"password":"synthetic-input"}`, csrf.Value, session, csrf); w.Code != 200 {
		t.Fatalf("password reveal=%d", w.Code)
	}
	if store.revealed != 2 {
		t.Fatalf("reveal not re-issued, calls=%d", store.revealed)
	}

	// 6. A wrong password is refused and shares the login lockout counter.
	bad := &fakePasswordLogin{sealed: true}
	badSecurity, _ := passwordSecurity(true, bad)
	badSecurity.Auth.Passwords = passVerifier{false}
	badHandler, e := badSecurity.Handler(nil)
	if e != nil {
		t.Fatal(e)
	}
	badRequest := requestFunc(badHandler, badSecurity)
	badBootstrap := badRequest("GET", "/api/v1/auth/csrf", "", "")
	badAnon := badBootstrap.Result().Cookies()[0]
	badGrant := badRequest("POST", "/api/v1/auth/desktop-session", "{}", badAnon.Value, badAnon)
	badSession, badCSRF := sessionCookies(t, badGrant)
	if w := badRequest("POST", "/api/v1/auth/password/reveal", `{"password":"wrong"}`, badCSRF.Value, badSession, badCSRF); w.Code != 401 {
		t.Fatalf("wrong password reveal=%d", w.Code)
	}
	if bad.revealed != 0 {
		t.Fatal("wrong password still reached the sealed copy")
	}

	// 7. A sealed copy that will not open is a fixed 503, never a placeholder.
	closed := &fakePasswordLogin{sealed: false}
	closedSecurity, _ := passwordSecurity(true, closed)
	closedHandler, e := closedSecurity.Handler(nil)
	if e != nil {
		t.Fatal(e)
	}
	closedRequest := requestFunc(closedHandler, closedSecurity)
	closedBootstrap := closedRequest("GET", "/api/v1/auth/csrf", "", "")
	closedAnon := closedBootstrap.Result().Cookies()[0]
	closedGrant := closedRequest("POST", "/api/v1/auth/desktop-session", "{}", closedAnon.Value, closedAnon)
	closedSession, closedCSRF := sessionCookies(t, closedGrant)
	if w := closedRequest("POST", "/api/v1/auth/password/reveal", `{"password":"synthetic-input"}`, closedCSRF.Value, closedSession, closedCSRF); w.Code != 503 {
		t.Fatalf("unreadable envelope=%d", w.Code)
	}

	// 8. Step-up expiry must not silently extend the reveal window either.
	clock.t = clock.t.Add(StepUpWindow)
	if w := request("POST", "/api/v1/auth/password/reveal", "{}", csrf.Value, session, csrf); w.Code == 200 {
		t.Fatal("readable envelope outlived the step-up window")
	}
}
