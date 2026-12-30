// Automatic first-run provisioning for the browser console.
//
// A fresh deployment used to require `hufud bootstrap` on the terminal to obtain
// a one-time code before the console would open. That step is a barrier for
// anyone who does not already know the command, and it exists only to prove the
// caller is local. The proof of locality is already available, so the same proof
// carries the creation directly: a genuine loopback visitor opens the console and
// the account is provisioned, then receives the session it just earned.
//
// The first session lets the local operator retrieve the generated login key.
//
// The security properties are unchanged from the one-time-code path:
//   - only a loopback request with a loopback Host and no forwarding headers may
//     provision, so a remote visitor cannot claim the first account;
//   - provisioning is idempotent and refuses to touch an existing account;
//   - the generated credential is stored encrypted and never returned in the
//     response body; the original local session may reveal it briefly on request.
package admin

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// AutoProvision is the callback the runtime supplies: it creates the first
// administrator when none exists and reports the username it created. It returns
// ok=false when provisioning is refused or unavailable, which the handler answers
// as a denial rather than a server error.
type AutoProvision func(r *http.Request, password string) (username string, ok bool)

// AutoProvisionEnabled reports whether this deployment may create the first
// account automatically. It is set only when the runtime is allowed to provision
// without the one-time code.
type autoProvisionRequest struct {
	Password string `json:"password"`
}

// firstRun provisions the first administrator for a local caller and issues the
// session in the same response.
func (s Security) firstRun(w http.ResponseWriter, r *http.Request) {
	if s.AutoProvision == nil {
		// No automatic path: tell the console to show the manual ceremony rather
		// than pretending the deployment is ready.
		authError(w, ErrUnavailable)
		return
	}
	if s.FirstRunLocal == nil || !s.FirstRunLocal(r) {
		authError(w, ErrInvalidCredentials)
		return
	}
	var input autoProvisionRequest
	// The body is optional here, unlike every other admin write: a caller that
	// only wants the automatic path sends none. Only a present-but-malformed body
	// is refused.
	media, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case r.ContentLength == 0:
		// no body supplied
	default:
		if mediaErr != nil || media != "application/json" {
			authError(w, ErrInvalidCredentials)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			authError(w, ErrInvalidCredentials)
			return
		}
	}
	password := strings.TrimSpace(input.Password)
	defer func() { input.Password = "" }()

	username, ok := s.AutoProvision(r, password)
	if !ok {
		authError(w, ErrInvalidCredentials)
		return
	}
	username = strings.TrimSpace(username)
	if username == "" {
		authError(w, ErrUnavailable)
		return
	}
	// The caller is local and just created this account, so it is the session's
	// rightful owner.
	s.issueWith(w, r, username, Session{InitialCredentialsUntil: s.nowClock().Now().Add(15 * time.Minute)})
}

// Only the original local provisioning session is eligible for this recovery.
// In particular, this does not satisfy the normal password step-up gate.
func (s Security) canRevealInitialCredentials(r *http.Request, session Session) bool {
	return s.FirstRunLocal != nil && s.FirstRunLocal(r) &&
		s.nowClock().Now().Before(session.InitialCredentialsUntil)
}
