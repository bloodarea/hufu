// password_login.go owns the desktop opt-in switch and the sealed password copy.
//
// The generated administrator password is readable from the console, but never
// without an authorization step: a web session must have re-proved the password
// within the step-up window, and every reveal is audited before the plaintext is
// written. The desktop bootstrap session is the one exception, because on a fresh
// install there is no password the operator could know yet; that session exists
// only while password login is disabled.
package admin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

var ErrPasswordLoginUnavailable = errors.New("password login support is unavailable")

// Credentials is the reveal payload. Both values are needed to sign in once
// password login is enabled, so they travel together behind one authorization.
// DesktopSessionView is the desktop bootstrap response. It mirrors the useful
// part of Session plus the provenance flag the console acts on.
type DesktopSessionView struct {
	Username   string    `json:"username"`
	ExpiresAt  time.Time `json:"expiresAt"`
	HostIssued bool      `json:"host_issued"`
}

type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPSeed string `json:"totp_seed"`
}

// PasswordLoginManager is the storage seam for the opt-in switch and the sealed
// copies. Implementations must never log or cache plaintext and must fail closed
// on any decryption error, reporting it rather than substituting a placeholder.
type PasswordLoginManager interface {
	// Status reports the switch plus whether a recoverable copy exists.
	Status(ctx context.Context) (PasswordLoginStatus, error)
	// SetEnabled persists the switch for the named account.
	SetEnabled(ctx context.Context, username string, enabled bool, now time.Time) error
	// Reveal returns the sealed password and TOTP seed for the named account.
	Reveal(ctx context.Context, username string) (Credentials, error)
}

func (s Security) passwordLoginStatus(r *http.Request) PasswordLoginStatus {
	status := PasswordLoginStatus{DesktopHosted: s.DesktopPasswordless}
	if s.PasswordLogin == nil {
		return status
	}
	stored, err := s.PasswordLogin.Status(r.Context())
	if err != nil {
		// Fail closed: an unreadable switch is reported as "password login on"
		// because that is the stricter state, and never as revealable.
		return PasswordLoginStatus{Enabled: true, DesktopHosted: s.DesktopPasswordless}
	}
	return PasswordLoginStatus{Enabled: stored.Enabled, Revealable: stored.Revealable, DesktopHosted: s.DesktopPasswordless}
}

// switchEnabled reads the persisted switch. A missing or unreadable manager is
// treated as "enabled" so the stricter branch always wins.
func (s Security) switchEnabled(r *http.Request) bool {
	if s.PasswordLogin == nil {
		return true
	}
	status, e := s.PasswordLogin.Status(r.Context())
	if e != nil {
		return true
	}
	return status.Enabled
}

func (s Security) setPasswordLogin(w http.ResponseWriter, r *http.Request) {
	if s.PasswordLogin == nil {
		authError(w, ErrPasswordLoginUnavailable)
		return
	}
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.Enabled == nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Code: "invalid_request"})
		return
	}
	session, _, e := readSession(r.Context(), s.Sessions, r, s.nowClock().Now())
	if e != nil {
		authError(w, e)
		return
	}
	username := strings.TrimSpace(session.Username)
	// Turning the switch ON is what protects the account from local passwordless
	// entry; turning it OFF re-opens that entry. Both directions are credential
	// decisions, so both need a real password proof. The only exempt caller is the
	// desktop bootstrap session while the switch is still off, because that
	// operator has no password to type yet.
	if !(session.HostIssued && s.DesktopPasswordless && !s.switchEnabled(r)) {
		if !RecentPassword(session, s.nowClock().Now()) {
			authError(w, ErrInvalidCredentials)
			return
		}
	}
	if e := s.PasswordLogin.SetEnabled(r.Context(), username, *input.Enabled, s.nowClock().Now()); e != nil {
		authError(w, ErrUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// desktopSession grants the desktop window its administrator session without a
// password. It is the single entry point for passwordless access and fails closed
// whenever the desktop host did not declare itself or the operator turned
// password login on.
func (s Security) desktopSession(w http.ResponseWriter, r *http.Request) {
	if !s.DesktopPasswordless || s.PasswordLogin == nil || s.DesktopAdmin == nil {
		authError(w, ErrInvalidCredentials)
		return
	}
	// A regular network caller cannot mint this short-lived, one-use grant.
	var input struct {
		Capability string `json:"capability"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if !s.DesktopGrant.Consume(input.Capability, s.nowClock().Now()) {
		authError(w, ErrInvalidCredentials)
		return
	}
	input.Capability = ""
	status, e := s.PasswordLogin.Status(r.Context())
	if e != nil {
		authError(w, ErrUnavailable)
		return
	}
	if status.Enabled {
		// Password login is on: the operator asked for the login ceremony, so the
		// host must not walk around it.
		authError(w, ErrInvalidCredentials)
		return
	}
	if existing, _, e := readSession(r.Context(), s.Sessions, r, s.nowClock().Now()); e == nil && existing.Username != "" {
		// Already authenticated: return the existing session instead of rotating it.
		writeJSON(w, http.StatusOK, existing)
		return
	}
	username, ok := s.DesktopAdmin()
	if !ok || strings.TrimSpace(username) == "" {
		authError(w, ErrUnavailable)
		return
	}
	username = strings.TrimSpace(username)
	sid, csrf, e := IssueDesktopSession(r.Context(), s.Sessions, username, s.nowClock().Now())
	if e != nil {
		authError(w, e)
		return
	}
	http.SetCookie(w, sid)
	http.SetCookie(w, csrf)
	// The response is an explicit projection: Session deliberately hides its
	// provenance from JSON, and the console needs to know this session came from
	// the desktop host rather than from a password ceremony.
	writeJSON(w, http.StatusOK, DesktopSessionView{
		Username: username, ExpiresAt: s.nowClock().Now().Add(SessionLifetime), HostIssued: true,
	})
}

func (s Security) revealPassword(w http.ResponseWriter, r *http.Request) {
	if s.PasswordLogin == nil {
		authError(w, ErrPasswordLoginUnavailable)
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	// A supplied password is always verified; omitting the body is only allowed on
	// the desktop bootstrap path described below. An empty password is NOT a
	// supplied password: treating it as one would let a client that sends
	// {"password":""} reach a verifier with an empty input.
	hasPassword := false
	if r.ContentLength != 0 {
		if !decodeJSON(w, r, &input) {
			return
		}
		hasPassword = strings.TrimSpace(input.Password) != ""
	}
	password := []byte(input.Password)
	defer clear(password)

	session, key, e := readSession(r.Context(), s.Sessions, r, s.nowClock().Now())
	if e != nil {
		authError(w, e)
		return
	}
	username := strings.TrimSpace(session.Username)
	// Authorization for the reveal, in order of strength:
	//   1. A supplied password must verify against the real account. It shares the
	//      login lockout counter, so a reveal cannot be brute-forced faster than a
	//      login and a wrong guess is indistinguishable from a wrong login.
	//   2. Otherwise the caller must hold the desktop bootstrap session AND
	//      password login must still be off. On a fresh install that operator has
	//      no password to type, and the console is showing a value nobody has read.
	//   3. Or the request belongs to the original local first-run session.
	//   4. Otherwise the session must already carry a recent password step-up.
	provenByPassword := false
	switch {
	case hasPassword:
		provenByPassword = true
		if e := s.Auth.RecheckPassword(r.Context(), username, password, r.RemoteAddr); e != nil {
			authError(w, e)
			return
		}
	case s.canRevealInitialCredentials(r, session):
		// A local first-run session can retrieve its generated credentials, but
		// only the actual password can unlock sensitive write operations.
	case session.HostIssued && s.DesktopPasswordless && !s.switchEnabled(r):
		// Permitted by design; see the comment above.
	default:
		if !RecentPassword(session, s.nowClock().Now()) {
			authError(w, ErrInvalidCredentials)
			return
		}
	}
	// The reveal is audited before the value is returned, so a successful reveal
	// always has a matching ledger row.
	credentials, e := s.PasswordLogin.Reveal(r.Context(), username)
	if e != nil {
		authError(w, ErrUnavailable)
		return
	}
	// Only a real password verification may extend the step-up window. A host
	// bootstrap session keeps its limited rights after a reveal.
	if provenByPassword {
		if e := s.Sessions.MarkPasswordVerified(r.Context(), key, s.nowClock().Now()); e != nil {
			authError(w, ErrUnavailable)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, credentials)
}
