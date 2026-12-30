// Passkey tests exercise RP-ID validation, challenge binding, single-use consumption, and credential persistence; fixtures must remain deterministic without weakening WebAuthn origin checks.
package admin

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

type testPasskeyUser struct {
	id    []byte
	creds []webauthn.Credential
}

func (u testPasskeyUser) WebAuthnID() []byte                         { return u.id }
func (u testPasskeyUser) WebAuthnName() string                       { return "admin" }
func (u testPasskeyUser) WebAuthnDisplayName() string                { return "Administrator" }
func (u testPasskeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type testPasskeyStore struct {
	user  testPasskeyUser
	saved int
}

func (s *testPasskeyStore) LoadPasskeyUser(context.Context, string) (webauthn.User, error) {
	return s.user, nil
}
func (s *testPasskeyStore) SavePasskey(context.Context, string, *webauthn.Credential) error {
	s.saved++
	return nil
}
func TestConfiguredPasskeyChallengeBoundAndSingleUse(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	store := &testPasskeyStore{user: testPasskeyUser{id: generated(t), creds: []webauthn.Credential{{ID: generated(t)}}}}
	p, e := NewPasskeys(&webauthn.Config{RPDisplayName: "Hufu"}, store, "https://localhost:8443", clock)
	if e != nil {
		t.Fatal(e)
	}
	if !p.Enabled() {
		t.Fatal("configured passkey disabled")
	}
	csrf, _ := randomValue()
	assertion, cookie, e := p.Begin(t.Context(), "admin", csrf)
	if e != nil {
		t.Fatal(e)
	}
	if assertion == nil || !cookie.HttpOnly || !cookie.Secure {
		t.Fatal("challenge/cookie missing")
	}
	if len(p.pending) != 1 {
		t.Fatal("server ceremony state missing")
	}
	r := httptest.NewRequest("POST", DefaultOrigin+"/api/v1/auth/passkey/finish", strings.NewReader("{}"))
	r.AddCookie(cookie)
	r.Header.Set(CSRFHeader, csrf)
	user, e := p.Finish(t.Context(), r)
	if !errors.Is(e, ErrInvalidCredentials) || user != "admin" {
		t.Fatal("invalid assertion accepted or account failure not attributable")
	}
	if len(p.pending) != 0 || store.saved != 0 {
		t.Fatal("invalid ceremony not consumed or counter persisted")
	}
	if _, e = p.Finish(t.Context(), r); !errors.Is(e, ErrInvalidCredentials) {
		t.Fatal("replay accepted")
	}
	_, cookie, e = p.Begin(t.Context(), "admin", csrf)
	if e != nil {
		t.Fatal(e)
	}
	clock.t = clock.t.Add(3 * time.Minute)
	r = httptest.NewRequest("POST", DefaultOrigin, strings.NewReader("{}"))
	r.AddCookie(cookie)
	r.Header.Set(CSRFHeader, csrf)
	if _, e = p.Finish(t.Context(), r); !errors.Is(e, ErrInvalidCredentials) {
		t.Fatal("expired ceremony accepted")
	}
}
