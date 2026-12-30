// Built-in auth handlers are inseparable from C9's security middleware.
package admin

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/bloodarea/hufu/internal/version"
)

// Security composes injected auth and session state. Business handlers must persist their
// own authorization/audit effects; a successful middleware check does not perform mutations.
type Security struct {
	Origin   string
	Auth     *Authenticator
	Sessions SessionStore
	Passkeys *Passkeys
	Clock    Clock
	// DesktopPasswordless grants the desktop window an administrator session when
	// password login is off. It is set only by the native desktop host; the HTTPS
	// --web listener never sets it, so a remote visitor cannot inherit it.
	DesktopPasswordless bool
	// DesktopGrant is issued only through the native in-process host.
	DesktopGrant *DesktopGrant
	// PasswordLogin is the authority for the opt-in switch and the sealed copy.
	// Nil means the deployment has no password-login support and every request
	// touching it fails closed.
	PasswordLogin PasswordLoginManager
	// DesktopAdmin resolves the provisioned administrator name for the desktop
	// bootstrap. It is required only when DesktopPasswordless is set.
	DesktopAdmin func() (string, bool)
	// AutoProvision creates the first administrator for a local caller without a
	// one-time code. It is supplied only by a runtime that may provision this way,
	// and it must refuse when an account already exists.
	AutoProvision AutoProvision
	FirstRunLocal func(*http.Request) bool
	// SettingsSecurity supplies the KEK status for authenticated settings reads.
	SettingsSecurity func() SettingsSecurity
}

func (s Security) nowClock() Clock {
	if s.Clock == nil {
		return RealClock{}
	}
	return s.Clock
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type errorResponse struct {
	Code string `json:"code"`
}

func authError(w http.ResponseWriter, e error) {
	code, status := "invalid_credentials", http.StatusUnauthorized
	if errors.Is(e, ErrTOTPRequired) {
		code = "totp_required"
	}
	if errors.Is(e, ErrLocked) {
		code, status = "temporarily_locked", http.StatusTooManyRequests
	}
	if errors.Is(e, ErrUnavailable) {
		code, status = "authentication_unavailable", http.StatusServiceUnavailable
	}
	if errors.Is(e, ErrPasskeyNotEnabled) {
		code, status = "passkey_not_enabled", http.StatusNotImplemented
	}
	writeJSON(w, status, errorResponse{Code: code})
}
func decodeJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		writeJSON(w, 415, errorResponse{Code: "json_required"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, 400, errorResponse{Code: "invalid_request"})
		return false
	}
	return true
}

// Handler seals built-in auth routes. Extra handler keys not in Routes() never become reachable.
func (s Security) Handler(business map[string]http.Handler) (http.Handler, error) {
	if s.Auth == nil || s.Auth.Store == nil || s.Auth.Passwords == nil || s.Auth.TOTP == nil || s.Sessions == nil {
		return nil, ErrUnavailable
	}
	h := map[string]http.Handler{}
	for k, v := range business {
		h[k] = v
	}
	h["GET /api/v1/auth/csrf"] = http.HandlerFunc(s.csrf)
	h["POST /api/v1/auth/login"] = http.HandlerFunc(s.login)
	h["POST /api/v1/auth/logout"] = http.HandlerFunc(s.logout)
	h["POST /api/v1/auth/step-up"] = http.HandlerFunc(s.stepUp)
	h["GET /api/v1/session"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, _ := SessionFromContext(r.Context())
		session.InitialCredentialsAvailable = s.canRevealInitialCredentials(r, session)
		now := s.nowClock().Now()
		var remaining int64
		if RecentPassword(session, now) {
			until := session.PasswordVerifiedAt.Add(StepUpWindow)
			if session.ExpiresAt.Before(until) {
				until = session.ExpiresAt
			}
			remaining = max(0, until.Sub(now).Milliseconds())
		}
		writeJSON(w, 200, struct {
			Session
			StepUpRemainingMs int64 `json:"stepUpRemainingMs"`
		}{session, remaining})
	})
	h["GET /api/v1/settings"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		view := SettingsView{Version: version.Version, Passkey: s.Passkeys.Status(), PasswordLogin: s.passwordLoginStatus(r)}
		if s.SettingsSecurity != nil {
			view.Security = s.SettingsSecurity()
		}
		session, _ := SessionFromContext(r.Context())
		if account, err := s.Auth.Store.LoadAdmin(r.Context(), session.Username); err == nil {
			required := !account.PasswordOnly
			view.Security.TOTPEnabled = &required
		}
		writeJSON(w, 200, view)
	})
	h["POST /api/v1/auth/desktop-session"] = http.HandlerFunc(s.desktopSession)
	h["POST /api/v1/auth/first-run"] = http.HandlerFunc(s.firstRun)
	h["PUT /api/v1/auth/password-login"] = http.HandlerFunc(s.setPasswordLogin)
	h["POST /api/v1/auth/password/reveal"] = http.HandlerFunc(s.revealPassword)
	h["GET /api/v1/sessions"] = http.HandlerFunc(s.listSessions)
	h["DELETE /api/v1/sessions/{id}"] = http.HandlerFunc(s.revokeSession)
	h["POST /api/v1/auth/passkey/begin"] = http.HandlerFunc(s.passkeyBegin)
	h["POST /api/v1/auth/passkey/finish"] = http.HandlerFunc(s.passkeyFinish)
	return NewRouter(s.Origin, s.Sessions, s.nowClock(), h)
}
func (s Security) csrf(w http.ResponseWriter, r *http.Request) {
	// Keep a live session's CSRF binding; rotate only anonymous bootstrap cookies.
	_, _, e := readSession(r.Context(), s.Sessions, r, s.nowClock().Now())
	if e == nil {
		w.WriteHeader(204)
		return
	}
	value, e := randomValue()
	if e != nil {
		authError(w, ErrUnavailable)
		return
	}
	http.SetCookie(w, CSRFCookie(value))
	w.WriteHeader(204)
}
func (s Security) issue(w http.ResponseWriter, r *http.Request, user string) {
	s.issueWith(w, r, user, Session{})
}
func (s Security) issueWith(w http.ResponseWriter, r *http.Request, user string, stamp Session) {
	sid, csrf, e := issueSession(r.Context(), s.Sessions, user, s.nowClock().Now(), stamp)
	if e != nil {
		authError(w, e)
		return
	}
	if old, e := r.Cookie(SessionCookieName); e == nil && validRandom(old.Value) {
		if e := s.Sessions.DeleteSession(r.Context(), sessionKey(old.Value)); e != nil {
			_ = s.Sessions.DeleteSession(r.Context(), sessionKey(sid.Value))
			authError(w, ErrUnavailable)
			return
		}
	}
	http.SetCookie(w, sid)
	http.SetCookie(w, csrf)
	w.WriteHeader(204)
}
func (s Security) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	password := []byte(input.Password)
	defer clear(password)
	e := s.Auth.Authenticate(r.Context(), input.Username, password, input.TOTP, r.RemoteAddr)
	if e != nil {
		authError(w, e)
		return
	}
	s.issue(w, r, strings.TrimSpace(input.Username))
}
func expireCookie(name string) *http.Cookie {
	return &http.Cookie{Name: name, Path: "/", Secure: true, HttpOnly: name != CSRFCookieName, SameSite: http.SameSiteStrictMode, MaxAge: -1}
}
func (s Security) logout(w http.ResponseWriter, r *http.Request) {
	_, k, e := readSession(r.Context(), s.Sessions, r, s.nowClock().Now())
	if e != nil {
		authError(w, ErrInvalidCredentials)
		return
	}
	if e = s.Sessions.DeleteSession(r.Context(), k); e != nil {
		authError(w, ErrUnavailable)
		return
	}
	http.SetCookie(w, expireCookie(SessionCookieName))
	http.SetCookie(w, expireCookie(CSRFCookieName))
	w.WriteHeader(204)
}
func (s Security) stepUp(w http.ResponseWriter, r *http.Request) {
	session, k, e := readSession(r.Context(), s.Sessions, r, s.nowClock().Now())
	if e != nil {
		authError(w, ErrInvalidCredentials)
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	password := []byte(input.Password)
	defer clear(password)
	if e = s.Auth.RecheckPassword(r.Context(), session.Username, password, r.RemoteAddr); e != nil {
		authError(w, e)
		return
	}
	if e = s.Sessions.MarkPasswordVerified(r.Context(), k, s.nowClock().Now()); e != nil {
		authError(w, ErrUnavailable)
		return
	}
	w.WriteHeader(204)
}
func (s Security) passkeyBegin(w http.ResponseWriter, r *http.Request) {
	if !s.Passkeys.Enabled() {
		authError(w, ErrPasskeyNotEnabled)
		return
	}
	var input struct {
		Username string `json:"username"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if e := s.Auth.CheckLocked(r.Context(), input.Username, r.RemoteAddr); e != nil {
		authError(w, e)
		return
	}
	assertion, cookie, e := s.Passkeys.Begin(r.Context(), input.Username, r.Header.Get(CSRFHeader))
	if e != nil {
		authError(w, e)
		return
	}
	http.SetCookie(w, cookie)
	writeJSON(w, 200, assertion)
}
func (s Security) passkeyFinish(w http.ResponseWriter, r *http.Request) {
	if !s.Passkeys.Enabled() {
		authError(w, ErrPasskeyNotEnabled)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	user, e := s.Passkeys.Finish(r.Context(), r)
	http.SetCookie(w, expireCookie(passkeyCookieName))
	if e != nil {
		if user != "" {
			_ = s.Auth.FailLogin(r.Context(), user, r.RemoteAddr)
		}
		authError(w, e)
		return
	}
	if e = s.Auth.CheckLocked(r.Context(), user, r.RemoteAddr); e != nil {
		authError(w, e)
		return
	}
	s.issue(w, r, user)
}

// No transport error or adapter error is exposed to clients; callers receive fixed error codes.

// listSessions projects only the caller's own live sessions with a random ref.
func (s Security) listSessions(w http.ResponseWriter, r *http.Request) {
	session, _ := SessionFromContext(r.Context())
	lister, ok := s.Sessions.(SessionLister)
	if !ok {
		writeJSON(w, 501, errorResponse{Code: "sessions_unavailable"})
		return
	}
	list, err := lister.ListSessions(r.Context(), session.Username)
	if err != nil {
		writeJSON(w, 503, errorResponse{Code: "sessions_unavailable"})
		return
	}
	if list == nil {
		list = []SessionSummary{}
	}
	writeJSON(w, 200, list)
}

// revokeSession drops one session of the caller's own account. The route is
// step-up protected, so a stolen cookie alone cannot evict the real operator.
func (s Security) revokeSession(w http.ResponseWriter, r *http.Request) {
	session, current, err := readSession(r.Context(), s.Sessions, r, s.nowClock().Now())
	if err != nil {
		authError(w, ErrInvalidCredentials)
		return
	}
	ref := r.PathValue("id")
	if !validRandom(ref) {
		writeJSON(w, 404, errorResponse{Code: "session_not_found"})
		return
	}
	revoker, ok := s.Sessions.(SessionLister)
	if !ok {
		writeJSON(w, 501, errorResponse{Code: "sessions_unavailable"})
		return
	}
	// Refuse to revoke any session that does not belong to the caller: the ref
	// space is process-global for the desktop window's convenience.
	list, err := revoker.ListSessions(r.Context(), session.Username)
	if err != nil {
		writeJSON(w, 503, errorResponse{Code: "sessions_unavailable"})
		return
	}
	found := false
	for _, item := range list {
		if item.Ref == ref {
			found = true
			break
		}
	}
	if !found {
		writeJSON(w, 404, errorResponse{Code: "session_not_found"})
		return
	}
	result, err := revoker.DeleteSessionRef(r.Context(), ref)
	if err != nil {
		writeJSON(w, 503, errorResponse{Code: "sessions_unavailable"})
		return
	}
	if !result {
		writeJSON(w, 404, errorResponse{Code: "session_not_found"})
		return
	}
	// Revoking the session that issued this request also clears the console's
	// own cookie, so the browser returns to the login form instead of holding a
	// dead cookie. Revoking any other session must NOT sign the operator out.
	if session.Ref == ref {
		if err := s.Sessions.DeleteSession(r.Context(), current); err != nil {
			writeJSON(w, 503, errorResponse{Code: "sessions_unavailable"})
			return
		}
		http.SetCookie(w, expireCookie(SessionCookieName))
		http.SetCookie(w, expireCookie(CSRFCookieName))
	}
	w.WriteHeader(204)
}
