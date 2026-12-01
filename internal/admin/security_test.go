// Security unit tests cover TLS defaults, cookie attributes, CSRF origin binding, lockout timing, step-up expiry, and explicit passkey disablement; injected clocks must not bypass production expiry semantics.
package admin

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (f *fakeClock) Now() time.Time { return f.t }

type fakeAdminStore struct {
	record AdminRecord
	lock   time.Time
}

func (s *fakeAdminStore) LoadAdmin(context.Context, string) (AdminRecord, error) {
	return s.record, nil
}
func (s *fakeAdminStore) SaveLockedUntil(_ context.Context, _ string, t time.Time) error {
	s.lock = t
	s.record.LockedUntil = t
	return nil
}

type passVerifier struct{ ok bool }

func (p passVerifier) VerifyPassword(context.Context, string, []byte) error {
	if p.ok {
		return nil
	}
	return ErrInvalidCredentials
}

type totpVerifier struct{ ok bool }

func (t totpVerifier) VerifyTOTP(context.Context, AdminRecord, string, time.Time) error {
	if t.ok {
		return nil
	}
	return ErrInvalidCredentials
}

func TestDefaultAdminListenAddressAndTLS13(t *testing.T) {
	cert := tls.Certificate{Certificate: [][]byte{{1}}}
	s, e := NewServer(Config{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if e != nil {
		t.Fatal(e)
	}
	if s.Addr() != DefaultListenAddr {
		t.Fatalf("got %s", s.Addr())
	}
	if s.TLSConfig().MinVersion != tls.VersionTLS13 {
		t.Fatal("TLS 1.3 not forced")
	}
	if _, e := NewServer(Config{Addr: "0.0.0.0:8443", TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}, http.NotFoundHandler()); e == nil {
		t.Fatal("wildcard listener accepted")
	}
}
func TestSessionCookieAttributes(t *testing.T) {
	c := SessionCookie("x")
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie attrs: %+v", c)
	}
}
func TestCSRFFailsMissingOriginAndToken(t *testing.T) {
	h := CSRF(DefaultOrigin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct{ name, origin, token string }{{"missing-origin", "", "x"}, {"bad-origin", "https://evil.example", "x"}, {"missing-token", DefaultOrigin, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:8443/api/v1/providers", nil)
			r.Header.Set("Origin", tc.origin)
			if tc.name == "missing-origin" {
				r.Header.Del("Origin")
			}
			if tc.token != "" {
				r.Header.Set(CSRFHeader, tc.token)
				r.AddCookie(CSRFCookie(tc.token))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("code=%d", w.Code)
			}
		})
	}
}
func TestCSRFAcceptsExactOriginAndDoubleSubmit(t *testing.T) {
	h := CSRF(DefaultOrigin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	r := httptest.NewRequest(http.MethodPost, DefaultOrigin+"/api/v1/providers", nil)
	r.Header.Set("Origin", DefaultOrigin)
	r.Header.Set(CSRFHeader, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	r.AddCookie(CSRFCookie(r.Header.Get(CSRFHeader)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("code=%d", w.Code)
	}
}
func TestLockoutAndUnlockWithInjectedClock(t *testing.T) {
	now := time.Unix(100, 0)
	clk := &fakeClock{t: now}
	st := &fakeAdminStore{record: AdminRecord{Username: "admin"}}
	a := &Authenticator{Store: st, Passwords: passVerifier{}, TOTP: totpVerifier{ok: false}, Clock: clk, FailureThreshold: 2, BaseLock: time.Minute}
	if e := a.Authenticate(context.Background(), "admin", []byte("bad"), "000000", "127.0.0.1:1"); e == nil {
		t.Fatal("first failure accepted")
	}
	if e := a.Authenticate(context.Background(), "admin", []byte("bad"), "000000", "127.0.0.1:1"); e == nil {
		t.Fatal("second failure accepted")
	}
	if !st.lock.After(now) {
		t.Fatal("locked_until not persisted")
	}
	if e := a.Authenticate(context.Background(), "admin", []byte("bad"), "000000", "127.0.0.1:1"); !errors.Is(e, ErrLocked) {
		t.Fatalf("got %v", e)
	}
	clk.t = st.lock.Add(time.Second)
	a.Passwords = passVerifier{ok: true}
	a.TOTP = totpVerifier{ok: true}
	if e := a.Authenticate(context.Background(), "admin", []byte("ok"), "123456", "127.0.0.1:1"); e != nil {
		t.Fatalf("unlock failed: %v", e)
	}
}
func TestStepUpWindowAndExpiry(t *testing.T) {
	clk := &fakeClock{t: time.Unix(100, 0)}
	store := NewMemorySessions()
	sc, _, e := IssueSession(context.Background(), store, "admin", clk.t)
	if e != nil {
		t.Fatal(e)
	}
	if e = store.MarkPasswordVerified(context.Background(), sessionKey(sc.Value), clk.t); e != nil {
		t.Fatal(e)
	}
	h := RequireStepUp(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), store, clk)
	r := httptest.NewRequest(http.MethodPost, DefaultOrigin+"/api/v1/providers", nil)
	r.AddCookie(sc)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("valid step-up: %d", w.Code)
	}
	clk.t = clk.t.Add(StepUpWindow + time.Second)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expired step-up: %d", w.Code)
	}
}
func TestUnknownRouteRejectedAndGETZeroPlaintext(t *testing.T) {
	store := NewMemorySessions()
	sc, _, e := IssueSession(context.Background(), store, "admin", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	h, e := NewRouter(DefaultOrigin, store, nil, map[string]http.Handler{"GET /api/v1/providers": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(ProviderView{ID: "p", Token: "secret"})
	})})
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest(http.MethodGet, DefaultOrigin+"/unknown", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown route=%d", w.Code)
	}
	r = httptest.NewRequest(http.MethodGet, DefaultOrigin+"/api/v1/providers", nil)
	r.AddCookie(sc)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	body := w.Body.String()
	if strings.Contains(strings.ToLower(body), "token") || strings.Contains(body, "secret") {
		t.Fatalf("sensitive output: %s", body)
	}
}
func TestPasskeyDisabledIsExplicit(t *testing.T) {
	p, err := NewPasskeys(nil, nil, DefaultOrigin, nil)
	if err != nil || p.Enabled() {
		t.Fatal("disabled passkey configuration")
	}
	if _, _, err := p.Begin(context.Background(), "admin", ""); !errors.Is(err, ErrPasskeyNotEnabled) {
		t.Fatalf("begin error: %v", err)
	}
	if _, err := p.Finish(context.Background(), httptest.NewRequest("POST", DefaultOrigin, nil)); !errors.Is(err, ErrPasskeyNotEnabled) {
		t.Fatalf("finish error: %v", err)
	}
}
