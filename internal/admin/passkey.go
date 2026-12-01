// WebAuthn ceremonies are optional, bound to a host-only browser cookie and consumed once.
package admin

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const passkeyCookieName = "__Host-hufu_admin_ceremony"

var ErrPasskeyRPID = errors.New("passkey requires a DNS Admin origin, for example https://localhost:8443")

// PasskeyStatus is a safe GET settings projection; Reason never contains adapter error details.
type PasskeyStatus struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason"`
}

func (p *Passkeys) Status() PasskeyStatus {
	if p == nil {
		return PasskeyStatus{Reason: "NotConfigured"}
	}
	return p.status
}

// PasskeyStore loads stable random user handles and enrolled credentials. SavePasskey must
// atomically persist the updated authenticator counter before a login is considered successful.
type PasskeyStore interface {
	LoadPasskeyUser(context.Context, string) (webauthn.User, error)
	SavePasskey(context.Context, string, *webauthn.Credential) error
}
type ceremony struct {
	user    string
	data    webauthn.SessionData
	expires time.Time
	csrf    [32]byte
}
type Passkeys struct {
	status  PasskeyStatus
	engine  *webauthn.WebAuthn
	store   PasskeyStore
	clock   Clock
	mu      sync.Mutex
	pending map[SessionKey]ceremony
}

// NewPasskeys(nil,nil,...) yields a disabled adapter. The only allowed RP origin is Admin origin.
func NewPasskeys(config *webauthn.Config, store PasskeyStore, origin string, clock Clock) (*Passkeys, error) {
	if config == nil {
		return &Passkeys{status: PasskeyStatus{Reason: "NotConfigured"}}, nil
	}
	if store == nil || !canonicalOrigin(origin) {
		return nil, ErrUnavailable
	}
	u, _ := url.Parse(origin)
	if protocol.ValidateRPID(u.Hostname()) != nil {
		return &Passkeys{status: PasskeyStatus{Reason: "RpIDInvalid"}}, ErrPasskeyRPID
	}
	c := *config
	c.RPOrigins = []string{origin}
	c.RPID = u.Hostname()
	c.RPAllowCrossOrigin = false
	c.RPOpaqueOrigins = nil
	c.RPTopOrigins = nil
	c.Debug = false
	engine, e := webauthn.New(&c)
	if e != nil {
		return nil, ErrUnavailable
	}
	if clock == nil {
		clock = RealClock{}
	}
	return &Passkeys{status: PasskeyStatus{Enabled: true, Reason: "Enabled"}, engine: engine, store: store, clock: clock, pending: map[SessionKey]ceremony{}}, nil
}
func (p *Passkeys) Enabled() bool { return p != nil && p.engine != nil && p.store != nil }
func (p *Passkeys) Begin(ctx context.Context, user, csrf string) (*protocol.CredentialAssertion, *http.Cookie, error) {
	if !p.Enabled() {
		return nil, nil, ErrPasskeyNotEnabled
	}
	if len(user) == 0 || len(user) > 128 || !validRandom(csrf) {
		return nil, nil, ErrInvalidCredentials
	}
	u, e := p.store.LoadPasskeyUser(ctx, user)
	if e != nil || u == nil || len(u.WebAuthnCredentials()) == 0 {
		return nil, nil, ErrInvalidCredentials
	}
	assertion, data, e := p.engine.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if e != nil {
		return nil, nil, ErrInvalidCredentials
	}
	id, e := randomValue()
	if e != nil {
		return nil, nil, ErrUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock.Now()
	for k, c := range p.pending {
		if !c.expires.After(now) {
			delete(p.pending, k)
		}
	}
	if len(p.pending) >= 1024 {
		return nil, nil, ErrUnavailable
	}
	p.pending[sessionKey(id)] = ceremony{user: user, data: *data, expires: now.Add(2 * time.Minute), csrf: sha256.Sum256([]byte(csrf))}
	return assertion, &http.Cookie{Name: passkeyCookieName, Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 120}, nil
}
func (p *Passkeys) Finish(ctx context.Context, r *http.Request) (string, error) {
	if !p.Enabled() {
		return "", ErrPasskeyNotEnabled
	}
	cookie, e := r.Cookie(passkeyCookieName)
	if e != nil || !validRandom(cookie.Value) {
		return "", ErrInvalidCredentials
	}
	k := sessionKey(cookie.Value)
	p.mu.Lock()
	c, ok := p.pending[k]
	delete(p.pending, k)
	p.mu.Unlock()
	if !ok {
		return "", ErrInvalidCredentials
	}
	if !c.expires.After(p.clock.Now()) || c.csrf != sha256.Sum256([]byte(r.Header.Get(CSRFHeader))) {
		return c.user, ErrInvalidCredentials
	}
	user, e := p.store.LoadPasskeyUser(ctx, c.user)
	if e != nil || user == nil {
		return c.user, ErrInvalidCredentials
	}
	credential, e := p.engine.FinishLogin(user, c.data, r)
	if e != nil || credential == nil || credential.Authenticator.CloneWarning {
		return c.user, ErrInvalidCredentials
	}
	if e := p.store.SavePasskey(ctx, c.user, credential); e != nil {
		return c.user, ErrUnavailable
	}
	return c.user, nil
}
