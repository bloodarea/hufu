// Sessions contain only random opaque identifiers; browser cookies never carry administrator records.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"sort"
	"sync"
	"time"
)

const SessionCookieName = "__Host-hufu_admin_session"
const CSRFCookieName = "__Host-hufu_admin_csrf"
const CSRFHeader = "X-CSRF-Token"
const StepUpWindow = 5 * time.Minute
const SessionLifetime = 8 * time.Hour

var ErrNoSession = errors.New("admin session missing or expired")

type SessionKey [32]byte
type Session struct {
	Username           string    `json:"username"`
	ExpiresAt          time.Time `json:"expiresAt"`
	PasswordVerifiedAt time.Time `json:"-"`
	// First-run credential recovery is scoped to the local provisioning session,
	// independent of a password step-up and without granting any write access.
	InitialCredentialsUntil     time.Time `json:"-"`
	InitialCredentialsAvailable bool      `json:"initialCredentialsAvailable,omitempty"`
	CSRFDigest                  [32]byte  `json:"-"`
	// HostIssued marks a session this process granted itself for the desktop
	// window instead of one an operator authenticated. It is the only session
	// kind that may pass the desktop passwordless gate, and it is never
	// password-verified, so step-up routes still demand a real recheck.
	HostIssued bool `json:"-"`
	// Ref is a random handle used to list and revoke one session without
	// exposing its cookie or store key. It is never derived from either.
	Ref     string `json:"-"`
	revoked chan struct{}
}

// Revoked closes when this in-memory session is removed. Long-lived handlers
// use it alongside their session expiry and request cancellation.
func (s Session) Revoked() <-chan struct{} { return s.revoked }

// SessionStore adapters must be concurrency-safe and atomically update password verification time.
type SessionStore interface {
	LoadSession(context.Context, SessionKey) (Session, error)
	SaveSession(context.Context, SessionKey, Session) error
	DeleteSession(context.Context, SessionKey) error
	MarkPasswordVerified(context.Context, SessionKey, time.Time) error
}

// UserSessionInvalidator is the optional capability a session store must offer
// before any route may rotate a credential. Rotating a password or a TOTP seed
// invalidates every session minted against the old proof, so a store that cannot
// enumerate and drop them must not allow the rotation to proceed at all.
type UserSessionInvalidator interface {
	DeleteSessionsFor(ctx context.Context, username string) error
}

// SessionSummary is the console projection of one live session. It carries no
// cookie, key or credential material.
type SessionSummary struct {
	Ref        string    `json:"id"`
	Username   string    `json:"username"`
	ExpiresAt  time.Time `json:"expires_at"`
	HostIssued bool      `json:"host_issued"`
}

// SessionLister is the optional capability required by the sessions route.
type SessionLister interface {
	ListSessions(ctx context.Context, username string) ([]SessionSummary, error)
	DeleteSessionRef(ctx context.Context, ref string) (bool, error)
}

type MemorySessions struct {
	mu     sync.Mutex
	authMu sync.Mutex
	values map[SessionKey]Session
	Clock  Clock
}

// LockAuthentication serializes proof and session issuance with credential changes.
func (m *MemorySessions) LockAuthentication() func() {
	m.authMu.Lock()
	return m.authMu.Unlock
}

func NewMemorySessions() *MemorySessions { return &MemorySessions{values: map[SessionKey]Session{}} }
func (m *MemorySessions) LoadSession(_ context.Context, k SessionKey) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.values[k]
	if !ok {
		return Session{}, ErrNoSession
	}
	return s, nil
}
func (m *MemorySessions) SaveSession(_ context.Context, k SessionKey, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.values == nil {
		m.values = map[SessionKey]Session{}
	}
	now := time.Now()
	if m.Clock != nil {
		now = m.Clock.Now()
	}
	for k, v := range m.values {
		if !v.ExpiresAt.After(now) {
			m.removeLocked(k)
		}
	}
	if len(m.values) >= 4096 {
		return ErrUnavailable
	}
	m.removeLocked(k)
	if s.Ref == "" {
		ref, err := randomValue()
		if err != nil {
			return ErrUnavailable
		}
		s.Ref = ref
	}
	s.revoked = make(chan struct{})
	m.values[k] = s
	return nil
}
func (m *MemorySessions) DeleteSession(_ context.Context, k SessionKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeLocked(k)
	return nil
}

func (m *MemorySessions) removeLocked(k SessionKey) {
	if s, exists := m.values[k]; exists {
		delete(m.values, k)
		close(s.revoked)
	}
}

// DeleteSessionsFor drops every live session belonging to username. It backs the
// credential-rotation route: once a password or TOTP seed changes, no session
// issued against the old proof may keep working. Deleting sessions is idempotent
// and never reports a failure for a user that simply had no live session.
func (m *MemorySessions) DeleteSessionsFor(_ context.Context, username string) error {
	if username == "" {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.values {
		if v.Username == username {
			m.removeLocked(k)
		}
	}
	return nil
}

// ListSessions returns the caller's own live sessions in expiry order.
func (m *MemorySessions) ListSessions(_ context.Context, username string) ([]SessionSummary, error) {
	if username == "" {
		return nil, ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.Clock != nil {
		now = m.Clock.Now()
	}
	var result []SessionSummary
	for _, v := range m.values {
		if v.Username != username || !v.ExpiresAt.After(now) {
			continue
		}
		result = append(result, SessionSummary{Ref: v.Ref, Username: v.Username, ExpiresAt: v.ExpiresAt, HostIssued: v.HostIssued})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ExpiresAt.Before(result[j].ExpiresAt) })
	return result, nil
}

// DeleteSessionRef revokes exactly one session of any account. Callers must
// authorize the target against the requester before invoking it.
func (m *MemorySessions) DeleteSessionRef(_ context.Context, ref string) (bool, error) {
	if !validRandom(ref) {
		return false, ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.values {
		if v.Ref == ref {
			m.removeLocked(k)
			return true, nil
		}
	}
	return false, nil
}

func (m *MemorySessions) MarkPasswordVerified(_ context.Context, k SessionKey, t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.values[k]
	if !ok {
		return ErrNoSession
	}
	s.PasswordVerifiedAt = t
	m.values[k] = s
	return nil
}
func randomValue() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func validRandom(s string) bool {
	b, e := base64.RawURLEncoding.DecodeString(s)
	return e == nil && len(b) == 32 && len(s) == 43
}
func sessionKey(raw string) SessionKey { return SessionKey(sha256.Sum256([]byte(raw))) }
func SessionCookie(value string) *http.Cookie {
	return &http.Cookie{Name: SessionCookieName, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(SessionLifetime.Seconds())}
}
func CSRFCookie(value string) *http.Cookie {
	return &http.Cookie{Name: CSRFCookieName, Value: value, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(SessionLifetime.Seconds())}
}
func IssueSession(ctx context.Context, store SessionStore, user string, now time.Time) (*http.Cookie, *http.Cookie, error) {
	return issueSession(ctx, store, user, now, Session{})
}

// IssueDesktopSession stamps the desktop-only host provenance onto the stored
// record. Callers must gate it behind config.DesktopPasswordless, which is set
// only by the native shell and never by the HTTPS --web listener.
func IssueDesktopSession(ctx context.Context, store SessionStore, user string, now time.Time) (*http.Cookie, *http.Cookie, error) {
	return issueSession(ctx, store, user, now, Session{HostIssued: true})
}

func issueSession(ctx context.Context, store SessionStore, user string, now time.Time, stamp Session) (*http.Cookie, *http.Cookie, error) {
	if store == nil || user == "" {
		return nil, nil, ErrUnavailable
	}
	sid, e := randomValue()
	if e != nil {
		return nil, nil, ErrUnavailable
	}
	csrf, e := randomValue()
	if e != nil {
		return nil, nil, ErrUnavailable
	}
	stamp.Username = user
	stamp.ExpiresAt = now.Add(SessionLifetime)
	stamp.CSRFDigest = sha256.Sum256([]byte(csrf))
	s := stamp
	if e := store.SaveSession(ctx, sessionKey(sid), s); e != nil {
		return nil, nil, ErrUnavailable
	}
	return SessionCookie(sid), CSRFCookie(csrf), nil
}
func readSession(ctx context.Context, store SessionStore, r *http.Request, now time.Time) (Session, SessionKey, error) {
	c, e := r.Cookie(SessionCookieName)
	if e != nil || !validRandom(c.Value) || store == nil {
		return Session{}, SessionKey{}, ErrNoSession
	}
	k := sessionKey(c.Value)
	s, e := store.LoadSession(ctx, k)
	if e != nil || s.Username == "" || !s.ExpiresAt.After(now) {
		return Session{}, SessionKey{}, ErrNoSession
	}
	return s, k, nil
}
func RecentPassword(s Session, now time.Time) bool {
	return !s.PasswordVerifiedAt.IsZero() && !s.PasswordVerifiedAt.After(now) && now.Sub(s.PasswordVerifiedAt) < StepUpWindow
}

type sessionContextKey struct{}

func SessionFromContext(ctx context.Context) (Session, bool) {
	s, ok := ctx.Value(sessionContextKey{}).(Session)
	return s, ok
}

// RequireStepUp always reads the authoritative session; arbitrary cookies never grant a step-up.
func RequireStepUp(next http.Handler, store SessionStore, clock Clock) http.Handler {
	if clock == nil {
		clock = RealClock{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _, e := readSession(r.Context(), store, r, clock.Now())
		if e != nil {
			http.Error(w, "authentication required", 401)
			return
		}
		if !RecentPassword(s, clock.Now()) {
			http.Error(w, "password recheck required", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}
