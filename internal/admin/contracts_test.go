// Contract tests verify that admin routes expose explicit security status, default-deny permissions, session expiry, and step-up lockout behavior without leaking sensitive values.
package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestInvalidPasskeyRPIDExplicitSettingsStatus(t *testing.T) {
	security, _ := securityFixture(t)
	store := &testPasskeyStore{}
	p, e := NewPasskeys(&webauthn.Config{RPDisplayName: "Hufu"}, store, DefaultOrigin, nil)
	if !errors.Is(e, ErrPasskeyRPID) || p == nil || p.Enabled() || p.Status().Reason != "RpIDInvalid" {
		t.Fatal("IP RP ID must return explicit configuration error and disabled status")
	}
	security.Passkeys = p
	h, e := security.Handler(nil)
	if e != nil {
		t.Fatal(e)
	}
	session, _, e := IssueSession(t.Context(), security.Sessions, "admin", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", DefaultOrigin+"/api/v1/settings", nil)
	r.AddCookie(session)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var view SettingsView
	if json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Passkey.Enabled || view.Passkey.Reason != "RpIDInvalid" {
		t.Fatal("readable settings status missing")
	}
}
func TestRoutePermissionsEverySensitiveOperationAndApproval(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	sessions := NewMemorySessions()
	sessions.Clock = clock
	sid, csrf, e := IssueSession(t.Context(), sessions, "admin", clock.t)
	if e != nil {
		t.Fatal(e)
	}
	handlers := map[string]http.Handler{}
	for _, route := range Routes() {
		handlers[route.Key()] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	}
	h, e := NewRouter(DefaultOrigin, sessions, clock, handlers)
	if e != nil {
		t.Fatal(e)
	}
	request := func(route Route) *httptest.ResponseRecorder {
		r := httptest.NewRequest(route.Method, DefaultOrigin+strings.ReplaceAll(route.Path, "{id}", "d1"), nil)
		r.Header.Set("Origin", DefaultOrigin)
		r.Header.Set(CSRFHeader, csrf.Value)
		r.AddCookie(sid)
		r.AddCookie(csrf)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, route := range Routes() {
		if route.Permission == PasswordStepUp {
			if request(route).Code != 403 {
				t.Fatalf("unverified sensitive operation %s accepted", route.Key())
			}
		}
	}
	approve := Route{Method: "POST", Path: "/api/v1/devices/{id}/approve"}
	if request(approve).Code != 204 {
		t.Fatal("approval incorrectly requires step-up")
	}
	if e = sessions.MarkPasswordVerified(t.Context(), sessionKey(sid.Value), clock.t); e != nil {
		t.Fatal(e)
	}
	for _, route := range Routes() {
		if route.Permission == PasswordStepUp {
			if request(route).Code != 204 {
				t.Fatalf("verified sensitive operation %s rejected", route.Key())
			}
		}
	}
	clock.t = clock.t.Add(StepUpWindow)
	for _, route := range Routes() {
		if route.Permission == PasswordStepUp {
			if request(route).Code != 403 {
				t.Fatalf("expired sensitive operation %s accepted", route.Key())
			}
		}
	}
	if RecentPassword(Session{PasswordVerifiedAt: clock.t.Add(time.Minute)}, clock.t) {
		t.Fatal("future password timestamp accepted")
	}
}
func TestSessionExpiryAndStepUpPasswordFailuresLock(t *testing.T) {
	security, clock := securityFixture(t)
	sessions := security.Sessions.(*MemorySessions)
	sid, _, e := IssueSession(t.Context(), sessions, "admin", clock.t)
	if e != nil {
		t.Fatal(e)
	}
	clock.t = clock.t.Add(SessionLifetime)
	r := httptest.NewRequest("GET", DefaultOrigin, nil)
	r.AddCookie(sid)
	if _, _, e := readSession(t.Context(), sessions, r, clock.t); e == nil {
		t.Fatal("expired session accepted")
	}
	security.Auth.Passwords = passVerifier{}
	security.Auth.FailureThreshold = 1
	if e = security.Auth.RecheckPassword(t.Context(), "admin", nil, "127.0.0.1:1"); e == nil {
		t.Fatal("bad password step-up accepted")
	}
	if e = security.Auth.RecheckPassword(t.Context(), "admin", nil, "127.0.0.1:1"); !errors.Is(e, ErrLocked) {
		t.Fatal("step-up password brute force not locked")
	}
}
