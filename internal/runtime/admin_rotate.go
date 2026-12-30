// admin_rotate.go owns the two credential-rotation routes the v0.1 console
// previously answered with 501:
//
//	POST /api/v1/providers/{id}/rotate   re-seal the STORED upstream credential
//	PUT  /api/v1/settings/auth           rotate the administrator's own factors
//
// Both are password-step-up routes. The Admin middleware proves the operator
// re-authenticated; this file only decides what changes.
//
// Rotation is deliberately distinct from replacement:
//
//   - PUT /providers/{id}/credentials takes a NEW credential from the caller.
//   - POST /providers/{id}/rotate re-wraps the EXISTING credential under a fresh
//     DEK and fresh nonces, so the envelope can be refreshed (for example after
//     a KEK version bump) without the operator ever re-typing the PAT.
//
// Neither route returns plaintext. Success is an empty 204 and the audit ledger
// records only the fact that a rotation happened.
package runtime

import (
	"context"
	"database/sql"
	"encoding/base32"
	"net/http"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/secret"
)

// providerRotationRow is the write-side projection needed to re-seal a stored
// credential. It deliberately omits config_json: rotation must not depend on a
// provider having a well-formed runtime config, only on its envelope columns.
type providerRotationRow struct {
	backend  string
	envelope secret.Envelope
}

func (r *Runtime) currentProviderEnvelope(ctx context.Context, id string) (providerRotationRow, error) {
	var row providerRotationRow
	err := r.db.QueryRowContext(ctx,
		`SELECT secret_backend,secrets_ciphertext,secrets_nonce,dek_wrapped,dek_wrapped_nonce,kek_version,crypto_version FROM providers WHERE id=?`,
		id,
	).Scan(&row.backend, &row.envelope.Ciphertext, &row.envelope.Nonce, &row.envelope.WrappedDEK, &row.envelope.WrappedDEKNonce, &row.envelope.KEKVersion, &row.envelope.CryptoVersion)
	if err != nil {
		return providerRotationRow{}, err
	}
	return row, nil
}

// providerRotate re-wraps the existing upstream credential. The plaintext never
// leaves this function: it is decrypted with the row's own KEK version (so rows
// sealed under an older KEK still rotate), immediately re-encrypted under the
// current version with a fresh DEK, and then cleared.
func (r *Runtime) providerRotate(w http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")
	if id == "" {
		adminError(w, 400, "invalid_provider_id")
		return
	}
	unlock := r.lockProviderRefresh(id)
	defer unlock()
	row, err := r.currentProviderEnvelope(req.Context(), id)
	if err == sql.ErrNoRows {
		adminError(w, 404, "provider_not_found")
		return
	}
	if err != nil {
		adminError(w, 503, "providers_unavailable")
		return
	}
	// Only the server-owned column family is rotatable. A Vault-backed provider
	// keeps its credential outside this table, so re-wrapping here would create a
	// second, diverging copy.
	if row.backend != "sqlite" {
		adminError(w, 409, "external_backend_managed")
		return
	}
	// Bind the read to the row's own KEK version: the current write version may
	// already be higher than the one this envelope was sealed with.
	oldAAD, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", row.envelope.KEKVersion)
	if err != nil {
		adminError(w, 503, "credential_encryption_failed")
		return
	}
	plain, err := secret.Decrypt(req.Context(), r.keys, oldAAD, row.envelope)
	if err != nil || len(plain) == 0 {
		clear(plain)
		// An unreadable credential is not silently replaced: that would destroy
		// the operator's only copy without telling them why.
		adminError(w, 409, "credential_unreadable")
		return
	}
	fresh, err := r.encryptProvider(req, id, string(plain))
	clear(plain)
	if err != nil {
		adminError(w, 503, "credential_encryption_failed")
		return
	}
	if !r.adminTransact(w, req, audit.Event{Action: "provider.credential_rotated"}, func(tx *sql.Tx) error {
		var backend string
		err := tx.QueryRowContext(req.Context(), `SELECT secret_backend FROM providers WHERE id=?`, id).Scan(&backend)
		if err == sql.ErrNoRows {
			return apiError(404, "provider_not_found")
		}
		if err != nil {
			return err
		}
		if backend != "sqlite" {
			return apiError(409, "external_backend_managed")
		}
		return requireAffected(tx.ExecContext(req.Context(),
			`UPDATE providers SET dek_wrapped=?,dek_wrapped_nonce=?,secrets_ciphertext=?,secrets_nonce=?,kek_version=?,crypto_version=?,updated_at=? WHERE id=? AND secrets_ciphertext=?`,
			fresh.WrappedDEK, fresh.WrappedDEKNonce, fresh.Ciphertext, fresh.Nonce, fresh.KEKVersion, fresh.CryptoVersion, time.Now().Unix(), id, row.envelope.Ciphertext))
	}) {
		return
	}
	w.WriteHeader(204)
}

// canonicalTOTPSeed normalises an operator-supplied authenticator secret.
//
// Authenticator apps display the secret grouped and sometimes padded, so the
// console must accept what the operator actually reads off the screen; the value
// written to admin_auth however has to be one canonical encoding, because the
// login verifier hands the stored bytes to the TOTP library verbatim.
func canonicalTOTPSeed(raw string) (string, bool) {
	normalised := strings.ToUpper(strings.TrimSpace(raw))
	normalised = strings.ReplaceAll(normalised, " ", "")
	normalised = strings.TrimRight(normalised, "=")
	if len(normalised) < 16 || len(normalised) > 64 {
		return "", false
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalised)
	if err != nil || len(decoded) < 10 {
		return "", false
	}
	clear(decoded)
	return normalised, true
}

// settingsAuth rotates the administrator's own authentication factors.
//
// Both inputs are optional so an operator can rotate only the TOTP seed or only
// the password, but a body that changes nothing is refused: a successful step-up
// that writes no change would only leave a misleading audit row behind.
//
// The caller supplies the new TOTP seed rather than receiving one. A
// server-generated seed would have to be echoed back over the very channel it is
// meant to protect, and the console has to display it exactly once anyway.
func (r *Runtime) settingsAuth(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Password string `json:"password"`
		TOTPSeed string `json:"totp_seed"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	defer func() { input.Password = ""; input.TOTPSeed = "" }()

	// Refuse a step-up that changes nothing BEFORE touching account state: the
	// answer must not depend on whether an administrator happens to exist yet.
	hasPassword := strings.TrimSpace(input.Password) != ""
	hasSeed := strings.TrimSpace(input.TOTPSeed) != ""
	if !hasPassword && !hasSeed {
		adminError(w, 400, "invalid_request")
		return
	}
	if hasPassword && len(input.Password) > 4096 {
		adminError(w, 400, "invalid_password")
		return
	}

	if r.adminSessions == nil {
		adminError(w, 503, "session_revocation_unavailable")
		return
	}

	var username string
	if err := r.db.QueryRowContext(req.Context(), `SELECT username FROM admin_auth ORDER BY username LIMIT 1`).Scan(&username); err != nil {
		adminError(w, 503, "admin_account_unavailable")
		return
	}

	// Declare both ciphertext variables up front so the closure below always sees
	// the same names whether or not each factor is being rotated.
	var seedCiphertext, seedNonce, sealedPassword, passwordNonce []byte
	var hash string
	if hasPassword {
		var err error
		hash, err = admin.HashPassword([]byte(input.Password))
		if err != nil {
			adminError(w, 400, "invalid_password")
			return
		}
	}

	if hasSeed {
		canonical, ok := canonicalTOTPSeed(input.TOTPSeed)
		if !ok {
			adminError(w, 400, "invalid_totp_seed")
			return
		}
		// Seal the canonical form, never the raw input: the decryptor returns
		// exactly what was sealed and the verifier expects canonical base32.
		ciphertext, nonce, err := r.sealAdminTOTP(username, canonical)
		if err != nil {
			adminError(w, 503, "credential_encryption_failed")
			return
		}
		seedCiphertext, seedNonce = ciphertext, nonce
	}

	// A password rotated here must also refresh the recoverable copy. Otherwise
	// the console would keep revealing the previous generated password while the
	// login path already refuses it.
	if hasPassword {
		var err error
		sealedPassword, passwordNonce, err = r.sealAdminPassword(username, []byte(input.Password))
		if err != nil {
			adminError(w, 503, "credential_encryption_failed")
			return
		}
	}

	if !r.adminTransact(w, req, audit.Event{Action: "admin.auth_rotated"}, func(tx *sql.Tx) error {
		now := time.Now().UTC().UnixMilli()
		if hasPassword {
			result, err := tx.ExecContext(req.Context(), `UPDATE admin_auth SET password_hash=?,updated_at=? WHERE username=?`, hash, now, username)
			if err != nil {
				return err
			}
			if err := requireAffected(result, nil); err != nil {
				return err
			}
			// ON CONFLICT keeps the existing switch value: rotating a password
			// must not silently turn the login ceremony on for a desktop install.
			if _, err := tx.ExecContext(req.Context(),
				`INSERT INTO admin_password_login (username,password_login_enabled,password_ciphertext,password_nonce,password_kek_version,created_at)
				 VALUES (?,0,?,?,?,?)
				 ON CONFLICT(username) DO UPDATE SET password_ciphertext=excluded.password_ciphertext,password_nonce=excluded.password_nonce,password_kek_version=excluded.password_kek_version`,
				username, sealedPassword, passwordNonce, r.cfg.KEKVersion, now); err != nil {
				return err
			}
		}
		if hasSeed {
			result, err := tx.ExecContext(req.Context(),
				`UPDATE admin_auth SET totp_secret_ciphertext=?,totp_nonce=?,totp_kek_version=?,updated_at=? WHERE username=?`,
				seedCiphertext, seedNonce, r.cfg.KEKVersion, now, username)
			if err != nil {
				return err
			}
			if err := requireAffected(result, nil); err != nil {
				return err
			}
		}
		return nil
	}) {
		return
	}
	// Revoke only after the transaction committed: a rolled-back rotation must
	// leave the operator's existing session exactly as it was, and a committed
	// one must not leave any session holding proof of the retired credential.
	_ = r.adminSessions.DeleteSessionsFor(req.Context(), username)
	w.WriteHeader(204)
}

/*
 */
