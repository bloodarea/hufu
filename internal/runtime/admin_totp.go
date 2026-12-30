// Admin TOTP state persists optional two-step verification settings.
package runtime

import (
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
)

// totpSetup reveals only the inactive authenticator setup key, after step-up.
// The same key must be proven by a valid code before it affects login.
func (r *Runtime) totpSetup(w http.ResponseWriter, req *http.Request) {
	session, _ := admin.SessionFromContext(req.Context())
	account, err := (sqliteAdminStore{db: r.db}).LoadAdmin(req.Context(), session.Username)
	if err != nil {
		adminError(w, 503, "admin_account_unavailable")
		return
	}
	if !account.PasswordOnly {
		adminError(w, 409, "totp_already_enabled")
		return
	}
	seed, err := (sqlTOTPDecryptor{keys: r.keys}).DecryptTOTP(req.Context(), account)
	if err != nil {
		adminError(w, 503, "authentication_unavailable")
		return
	}
	defer clear(seed)
	if !r.adminTransact(w, req, audit.Event{Action: "admin.totp_setup_viewed", Resource: "admin_auth"}, func(*sql.Tx) error { return nil }) {
		return
	}
	adminJSON(w, 200, map[string]string{"totp_seed": string(seed)})
}

func (r *Runtime) setTOTP(auth *admin.Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var input struct {
			Enabled *bool  `json:"enabled"`
			Code    string `json:"code"`
		}
		if !adminDecode(w, req, &input) {
			return
		}
		if input.Enabled == nil || len(input.Code) != 6 {
			adminError(w, 400, "invalid_totp_code")
			return
		}
		for _, ch := range input.Code {
			if ch < '0' || ch > '9' {
				adminError(w, 400, "invalid_totp_code")
				return
			}
		}
		session, _ := admin.SessionFromContext(req.Context())
		if r.adminSessions == nil {
			adminError(w, 503, "session_revocation_unavailable")
			return
		}
		switch err := auth.VerifyTOTPChange(req.Context(), session.Username, input.Code, req.RemoteAddr); {
		case errors.Is(err, admin.ErrLocked):
			adminError(w, 429, "temporarily_locked")
			return
		case errors.Is(err, admin.ErrInvalidCredentials):
			adminError(w, 422, "invalid_totp_code")
			return
		case err != nil:
			adminError(w, 503, "authentication_unavailable")
			return
		}

		action := "admin.totp_enabled"
		if !*input.Enabled {
			action = "admin.totp_disabled"
		}
		var sealed, nonce []byte
		if !*input.Enabled {
			fresh, err := newAdminTOTPSeed()
			if err == nil {
				sealed, nonce, err = r.sealAdminTOTP(session.Username, fresh)
			}
			if err != nil {
				adminError(w, 503, "authentication_unavailable")
				return
			}
		}
		if !r.adminTransact(w, req, audit.Event{Action: action, Resource: "admin_auth"}, func(tx *sql.Tx) error {
			now := time.Now().UTC().UnixMilli()
			var result sql.Result
			var err error
			if *input.Enabled {
				result, err = tx.ExecContext(req.Context(), `UPDATE admin_auth SET totp_required=1,updated_at=? WHERE username=? AND totp_required=0`, now, session.Username)
			} else {
				result, err = tx.ExecContext(req.Context(), `UPDATE admin_auth SET totp_required=0,totp_secret_ciphertext=?,totp_nonce=?,totp_kek_version=?,updated_at=? WHERE username=? AND totp_required=1`,
					sealed, nonce, r.cfg.KEKVersion, now, session.Username)
			}
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil {
				return err
			} else if n != 1 {
				return apiError(409, "totp_policy_unchanged")
			}
			if *input.Enabled {
				// Opting in also turns on the desktop login prompt, so a
				// restart cannot silently skip the newly enabled factor.
				if _, err := tx.ExecContext(req.Context(), `INSERT INTO admin_password_login(username,password_login_enabled,created_at)
					VALUES(?,1,?) ON CONFLICT(username) DO UPDATE SET password_login_enabled=1`, session.Username, now); err != nil {
					return err
				}
			}
			return nil
		}) {
			return
		}
		// The in-memory store invalidates all sessions of this administrator.
		if err := r.adminSessions.DeleteSessionsFor(req.Context(), session.Username); err != nil {
			adminError(w, 503, "session_revocation_unavailable")
			return
		}
		w.WriteHeader(204)
	}
}
