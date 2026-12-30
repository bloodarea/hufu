// C9 is a fixed method/path/permission contract. Adding a handler never adds an allowed route.
package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"net/url"
	"path"
	"strings"
)

type Permission string

const (
	Public         Permission = "public"
	Authenticated  Permission = "authenticated"
	PasswordStepUp Permission = "password-step-up"
)

type Route struct {
	Method     string
	Path       string
	Permission Permission
}

var routes = []Route{
	{"GET", "/api/v1/auth/csrf", Public},
	{"POST", "/api/v1/auth/login", Public},
	{"GET", "/api/v1/auth/bootstrap", Public},
	{"POST", "/api/v1/auth/bootstrap", Public},
	// Local first-run creation. The handler requires a genuine loopback caller
	// with a loopback Host and no forwarding headers, and refuses once an account
	// exists, so it cannot be used to claim a deployment remotely.
	{"POST", "/api/v1/auth/first-run", Public},
	// Desktop-only passwordless bootstrap. The handler refuses unless the native
	// host declared desktop mode AND password login is disabled, so the HTTPS
	// --web listener can never obtain a session here.
	{"POST", "/api/v1/auth/desktop-session", Public},
	{"POST", "/api/v1/auth/passkey/begin", Public},
	{"POST", "/api/v1/auth/passkey/finish", Public},
	{"GET", "/api/v1/session", Authenticated},
	{"GET", "/api/v1/sessions", Authenticated},
	{"DELETE", "/api/v1/sessions/{id}", PasswordStepUp},
	{"POST", "/api/v1/auth/logout", Authenticated},
	{"POST", "/api/v1/auth/step-up", Authenticated},
	{"GET", "/api/v1/overview", Authenticated},
	{"GET", "/api/v1/access-code/qr", Authenticated},
	{"GET", "/api/v1/devices", Authenticated},
	{"POST", "/api/v1/devices/{id}/approve", Authenticated},
	{"POST", "/api/v1/devices/{id}/reject", Authenticated},
	{"PATCH", "/api/v1/devices/{id}", Authenticated},
	{"POST", "/api/v1/devices/{id}/revoke", PasswordStepUp},
	{"POST", "/api/v1/devices/{id}/pause", Authenticated},
	{"POST", "/api/v1/devices/{id}/resume", Authenticated},
	{"GET", "/api/v1/credentials", Authenticated},
	{"POST", "/api/v1/credentials/{id}/retry-revoke", PasswordStepUp},
	{"GET", "/api/v1/providers", Authenticated},
	{"GET", "/api/v1/providers/{id}/resources", Authenticated},
	{"GET", "/api/v1/providers/{id}/registered-resources", Authenticated},
	{"POST", "/api/v1/providers/{id}/registered-resources", PasswordStepUp},
	{"DELETE", "/api/v1/providers/{id}/registered-resources", PasswordStepUp},
	{"POST", "/api/v1/providers", PasswordStepUp},
	{"PUT", "/api/v1/providers/{id}/config", PasswordStepUp},
	{"PATCH", "/api/v1/providers/{id}/status", PasswordStepUp},
	{"PUT", "/api/v1/providers/{id}/credentials", PasswordStepUp},
	{"POST", "/api/v1/providers/{id}/rotate", PasswordStepUp},
	{"POST", "/api/v1/providers/{id}/connectivity", Authenticated},
	{"POST", "/api/v1/providers/oauth/git/begin", PasswordStepUp},
	{"POST", "/api/v1/providers/oauth/git/finish", PasswordStepUp},
	{"DELETE", "/api/v1/providers/{id}", PasswordStepUp},
	{"GET", "/api/v1/policies", Authenticated},
	{"POST", "/api/v1/policies", Authenticated},
	{"PUT", "/api/v1/policies/{id}", Authenticated},
	{"DELETE", "/api/v1/policies/{id}", Authenticated},
	{"GET", "/api/v1/audit", Authenticated},
	{"GET", "/api/v1/events", Authenticated},
	{"GET", "/api/v1/settings", Authenticated},
	{"GET", "/api/v1/update/check", Authenticated},
	{"POST", "/api/v1/update/prepare", Authenticated},
	{"POST", "/api/v1/update/apply", PasswordStepUp},
	{"PUT", "/api/v1/settings/auth", PasswordStepUp},
	{"GET", "/api/v1/settings/totp/setup", PasswordStepUp},
	{"PUT", "/api/v1/settings/totp", PasswordStepUp},
	{"POST", "/api/v1/settings/kek/rotate", PasswordStepUp},
	// Backup downloads a full copy of the deployment database, which contains
	// every stored credential envelope and audit row, so it requires a recent
	// password verification like other high-impact reads.
	{"GET", "/api/v1/settings/database/backup", PasswordStepUp},
	// Restore writes the uploaded snapshot to a NEW file and never replaces the
	// live database, so it can run while the service holds its own lock.
	{"POST", "/api/v1/settings/database/restore", PasswordStepUp},
	// Desktop password login is an opt-in switch. Turning it on or off re-enables
	// or revokes the operator's ability to reach the console, so it requires the
	// same recent re-authentication as every other credential-changing route.
	{"PUT", "/api/v1/auth/password-login", PasswordStepUp},
	// Reading the generated password is gated in the handler by a one-shot
	// credential unlock; the route itself is authenticated only.
	{"POST", "/api/v1/auth/password/reveal", Authenticated},
	{"GET", "/api/v1/kill-switch", Authenticated},
	{"PUT", "/api/v1/kill-switch", PasswordStepUp},
}

func Routes() []Route            { return append([]Route(nil), routes...) }
func (r Route) Key() string      { return r.Method + " " + r.Path }
func unsafeMethod(m string) bool { return m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE" }
func originMatches(r *http.Request, origin string) bool {
	if !canonicalOrigin(origin) {
		return false
	}
	// A supplied Origin is authoritative: Referer cannot override a mismatching Origin.
	if o := r.Header.Values("Origin"); len(o) > 0 {
		if len(o) != 1 || o[0] != origin {
			return false
		}
	}
	ref := r.Header.Values("Referer")
	if len(ref) > 0 {
		if len(ref) != 1 {
			return false
		}
		u, e := url.Parse(ref[0])
		if e != nil || u.User != nil || u.Fragment != "" || u.Scheme+"://"+u.Host != origin {
			return false
		}
	}
	return len(r.Header.Values("Origin")) == 1 || len(ref) == 1
}
func csrfMatches(r *http.Request) bool {
	h := r.Header.Values(CSRFHeader)
	if len(h) != 1 || !validRandom(h[0]) {
		return false
	}
	var value string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == CSRFCookieName {
			value = c.Value
			count++
		}
	}
	return count == 1 && validRandom(value) && subtle.ConstantTimeCompare([]byte(value), []byte(h[0])) == 1
}

// CSRF applies even to login and logout. GET /auth/csrf bootstraps the host-only cookie.
func CSRF(origin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unsafeMethod(r.Method) && (!originMatches(r, origin) || !csrfMatches(r)) {
			http.Error(w, "request verification required", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// NewRouter attaches handlers exclusively to C9 routes. Keys use Route.Key(). Missing handlers
// remain 404. No frontend or arbitrary filesystem fallback is mounted below /api/v1/.
func NewRouter(origin string, sessions SessionStore, clock Clock, handlers map[string]http.Handler) (http.Handler, error) {
	if !canonicalOrigin(origin) {
		return nil, ErrUnavailable
	}
	if clock == nil {
		clock = RealClock{}
	}
	mux := http.NewServeMux()
	for _, route := range routes {
		route := route
		handler := handlers[route.Key()]
		mux.HandleFunc(route.Key(), func(w http.ResponseWriter, r *http.Request) {
			if r.Method != route.Method || handler == nil {
				http.NotFound(w, r)
				return
			}
			// Serialize session issuance with credential changes, including the
			// session check for concurrent settings requests after revocation.
			switch route.Key() {
			case "POST /api/v1/auth/login", "POST /api/v1/auth/passkey/finish",
				"POST /api/v1/auth/desktop-session", "PUT /api/v1/settings/auth", "PUT /api/v1/auth/password-login",
				"GET /api/v1/settings/totp/setup", "PUT /api/v1/settings/totp":
				if gate, ok := sessions.(interface{ LockAuthentication() func() }); ok {
					defer gate.LockAuthentication()()
				}
			}
			if route.Permission != Public {
				s, _, e := readSession(r.Context(), sessions, r, clock.Now())
				if e != nil {
					http.Error(w, "authentication required", 401)
					return
				}
				if unsafeMethod(r.Method) {
					h := sha256.Sum256([]byte(r.Header.Get(CSRFHeader)))
					if subtle.ConstantTimeCompare(h[:], s.CSRFDigest[:]) != 1 {
						http.Error(w, "request verification required", 403)
						return
					}
				}
				if route.Permission == PasswordStepUp && !RecentPassword(s, clock.Now()) {
					// Signal the server gate separately from generic forbidden
					// responses. The handler was not entered.
					w.Header().Set("X-Hufu-Password-Recheck", "required")
					http.Error(w, "password recheck required", 403)
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, s))
			}
			handler.ServeHTTP(w, r)
		})
	}
	guarded := CSRF(origin, mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if path.Clean(r.URL.Path) != r.URL.Path || strings.Contains(r.URL.EscapedPath(), "%") || strings.Contains(r.URL.Path, "//") {
			http.NotFound(w, r)
			return
		}
		allowed := false
		for _, route := range routes {
			if route.Method == r.Method && routePathMatches(route.Path, r.URL.Path) {
				allowed = true
				break
			}
		}
		if !allowed {
			http.NotFound(w, r)
			return
		}
		guarded.ServeHTTP(w, r)
	}), nil
}
func routePathMatches(pattern, raw string) bool {
	p := strings.Split(pattern, "/")
	s := strings.Split(raw, "/")
	if len(p) != len(s) {
		return false
	}
	for i, v := range p {
		if v == "{id}" {
			if s[i] == "" {
				return false
			}
			continue
		}
		if v != s[i] {
			return false
		}
	}
	return true
}

type SettingsView struct {
	Version string        `json:"version"`
	Passkey PasskeyStatus `json:"passkey"`
	// PasswordLogin exposes only the switch state and whether a recoverable copy
	// exists. The password itself never travels in this projection.
	PasswordLogin PasswordLoginStatus `json:"password_login"`
	Security      SettingsSecurity    `json:"security"`
}

// SettingsSecurity reports the active KEK source type and version and whether rotation is available.
type SettingsSecurity struct {
	TOTPEnabled          *bool  `json:"totp_enabled,omitempty"`
	KEKSource            string `json:"kek_source"`
	KEKVersion           uint32 `json:"kek_version"`
	KEKRotationAvailable bool   `json:"kek_rotation_available"`
}

// PasswordLoginStatus is a deliberately opaque projection: it carries booleans,
// never the sealed password, its nonce or its KEK version.
type PasswordLoginStatus struct {
	Enabled       bool `json:"enabled"`
	Revealable    bool `json:"revealable"`
	DesktopHosted bool `json:"desktop_hosted"`
}

// ProviderView is the only upstream configuration projection intended for GET responses.
type ProviderView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Token         string `json:"-"`
	Secret        string `json:"-"`
	PAT           string `json:"-"`
	PrivateKey    string `json:"-"`
	Authorization string `json:"-"`
}

// AuditEvent is C9's safe SSE payload. No arbitrary metadata or credential fields are accepted.
// GET /events sends event: audit, id: <ID>, data: JSON(AuditEvent); resume uses Last-Event-ID.
// CorrelationID was added by the C9 v1.2 revision so the console can join a live
// event with its ledger row. It is always server-generated request metadata and
// is omitted when empty, keeping the four frozen fields intact.
type AuditEvent struct {
	ID            string `json:"id"`
	Time          string `json:"time"`
	Kind          string `json:"kind"`
	Outcome       string `json:"outcome"`
	CorrelationID string `json:"correlation_id,omitempty"`
}
