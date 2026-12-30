// Automatic first-run provisioning callback for the browser console.
//
// The admin layer owns the response (it issues the session); this file supplies
// the creation itself, including the locality proof that decides whether a caller
// may claim the first account.
//
// The session is issued together with the creation, so the trusted local
// operator can save the generated administrator login key.
package runtime

import (
	"net/http"
	"strings"
	"time"
)

// autoProvision creates the first administrator for a local caller. It reports
// ok=false for a remote caller, an existing account's refusal, or an unavailable
// store, so the handler answers with a single denial code instead of describing
// which check failed.
func (r *Runtime) autoProvision(req *http.Request, password string) (string, bool) {
	if r == nil || r.db == nil || r.keys == nil || r.writer == nil {
		return "", false
	}
	// The caller must be local. This is the same proof the one-time code path
	// requires, so dropping the code does not widen who may create the account.
	if !loopbackBootstrapRequest(req) {
		return "", false
	}

	exists, err := r.adminExists(req.Context())
	if err != nil {
		return "", false
	}
	if exists {
		return "", false
	}

	var candidate []byte
	if password != "" {
		raw := []byte(password)
		if !validBootstrapPassword(raw) {
			return "", false
		}
		candidate = raw
	} else {
		generated, err := generateDesktopPassword()
		if err != nil {
			return "", false
		}
		candidate = generated
	}
	defer clear(candidate)

	seed, err := newAdminTOTPSeed()
	if err != nil {
		return "", false
	}
	// The first session is issued by the handler; later logins need the password.
	if err := r.provisionAdmin(req.Context(), desktopAdminUsername, candidate, seed, true, false, time.Now()); err != nil {
		// A concurrent caller that did not create the account never receives a session.
		return "", false
	}
	return strings.TrimSpace(desktopAdminUsername), true
}
