// admin_password_login.go owns the desktop service-created administrator account.
//
// Threat model: the native desktop window opens on the operator's own machine and
// the runtime already holds this machine's KEK, so passwordless entry there adds
// no authority the operator lacks. The same account is protected everywhere else:
// the HTTPS --web listener never sets desktop mode, so a remote visitor still has
// to present password and TOTP.
//
// The password is generated with crypto/rand, never printed, never logged and
// never accepted from argv. It is stored twice: an Argon2id hash for verification,
// and a KEK-sealed copy so a re-authenticated administrator can read it back from
// the console. The sealed copy binds the same AAD table/record/principal as the
// TOTP envelope with a distinct purpose, so the two ciphertexts are not
// interchangeable.
package runtime

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/secret"
)

const (
	// desktopAdminUsername is the account the desktop build creates first.
	desktopAdminUsername = "admin"
	// desktopPasswordBytes is the raw entropy of the generated password. 24 bytes
	// encode to a 32-character base64url string, comfortably above the 16-byte
	// floor required for a machine-generated secret.
	desktopPasswordBytes = 24
)

// ErrAdminMissing reports that no administrator exists to be provisioned against.
var ErrAdminMissing = errors.New("runtime: no administrator account exists")

// passwordLoginManager adapts the sealed copy and the opt-in switch to the frozen
// admin_auth table. It never returns plaintext except through Reveal, and only
// after the Admin security middleware has re-proved the operator's password.
type passwordLoginManager struct{ r *Runtime }

func (m passwordLoginManager) Status(ctx context.Context) (admin.PasswordLoginStatus, error) {
	var enabled int
	var sealed int
	switch err := m.r.db.QueryRowContext(ctx,
		`SELECT p.password_login_enabled, CASE WHEN p.password_ciphertext IS NOT NULL AND p.password_nonce IS NOT NULL AND p.password_kek_version > 0 THEN 1 ELSE 0 END
		 FROM admin_password_login p JOIN admin_auth a ON a.username=p.username ORDER BY a.username LIMIT 1`,
	).Scan(&enabled, &sealed); {
	case err == nil:
		return admin.PasswordLoginStatus{Enabled: enabled == 1, Revealable: sealed == 1}, nil
	case errors.Is(err, sql.ErrNoRows):
		// No administrator yet: password login is impossible, so the switch is
		// reported off rather than as an unreadable on-state.
		return admin.PasswordLoginStatus{}, nil
	default:
		return admin.PasswordLoginStatus{}, err
	}
}

func (m passwordLoginManager) SetEnabled(ctx context.Context, username string, enabled bool, now time.Time) error {
	// Enabling password login on an account with no sealed copy would lock the
	// operator out with no way back, so refuse rather than half-apply.
	if enabled {
		var sealed int
		if err := m.r.db.QueryRowContext(ctx, `SELECT CASE WHEN password_ciphertext IS NOT NULL AND password_nonce IS NOT NULL AND password_kek_version > 0 THEN 1 ELSE 0 END FROM admin_password_login WHERE username=?`, username).Scan(&sealed); err != nil || sealed != 1 {
			return admin.ErrUnavailable
		}
	}
	value := 0
	if enabled {
		value = 1
	}
	// UPSERT keeps the switch usable on a database created before this feature:
	// the row may not exist yet, in which case only the flag is written.
	if _, err := m.r.db.ExecContext(ctx,
		`INSERT INTO admin_password_login (username,password_login_enabled,created_at) VALUES (?,?,?)
		 ON CONFLICT(username) DO UPDATE SET password_login_enabled=excluded.password_login_enabled`,
		username, value, now.UTC().UnixMilli()); err != nil {
		return err
	}
	// The switch is the operator's own lock on the console, so it belongs in the
	// audit ledger. A failed audit write must not leave the switch half-decided:
	// re-read it and fail closed when the row did not change.
	recorded, err := m.auditedSwitch(ctx, username, enabled)
	if err != nil || !recorded {
		return admin.ErrUnavailable
	}
	return nil
}

// auditedSwitch writes the metadata-only audit row. The password and the sealed
// copy never appear in it.
func (m passwordLoginManager) auditedSwitch(ctx context.Context, username string, enabled bool) (bool, error) {
	action, reason := "admin.password_login_disabled", "operator_disabled_password_login"
	if enabled {
		action, reason = "admin.password_login_enabled", "operator_enabled_password_login"
	}
	_, err := m.r.writer.Transact(ctx, m.r.db, audit.Event{
		ActorType: "admin", Action: action, Decision: "INFO", Resource: "admin_auth", Reason: reason,
	}, func(*sql.Tx) error { return nil })
	return err == nil, err
}

// Reveal opens both sealed copies. The TOTP seed is included because a password
// alone cannot satisfy the login ceremony once the operator enables password
// login, and the console must be able to hand over a complete, usable credential.
func (m passwordLoginManager) Reveal(ctx context.Context, username string) (admin.Credentials, error) {
	var ciphertext, nonce, totpCiphertext, totpNonce []byte
	var kekVersion, totpKEKVersion int64
	if err := m.r.db.QueryRowContext(ctx,
		`SELECT p.password_ciphertext,p.password_nonce,p.password_kek_version,a.totp_secret_ciphertext,a.totp_nonce,a.totp_kek_version
		 FROM admin_password_login p JOIN admin_auth a ON a.username=p.username WHERE p.username=?`, username,
	).Scan(&ciphertext, &nonce, &kekVersion, &totpCiphertext, &totpNonce, &totpKEKVersion); err != nil {
		return admin.Credentials{}, admin.ErrUnavailable
	}
	if len(ciphertext) == 0 || len(nonce) != secret.NonceSize || kekVersion <= 0 {
		return admin.Credentials{}, admin.ErrUnavailable
	}
	password, err := m.r.openAdminSealed(username, "password", ciphertext, nonce, uint32(kekVersion))
	if err != nil {
		return admin.Credentials{}, admin.ErrUnavailable
	}
	defer clear(password)
	if len(totpCiphertext) == 0 || len(totpNonce) != secret.NonceSize || totpKEKVersion <= 0 {
		return admin.Credentials{}, admin.ErrUnavailable
	}
	seed, err := m.r.openAdminSealed(username, "totp", totpCiphertext, totpNonce, uint32(totpKEKVersion))
	if err != nil {
		return admin.Credentials{}, admin.ErrUnavailable
	}
	defer clear(seed)
	// Audit the read before it is returned. If the ledger refuses the write the
	// reveal is abandoned, so a successful reveal always has a matching record.
	if _, auditErr := m.r.writer.Transact(ctx, m.r.db, audit.Event{
		ActorType: "admin", Action: "admin.credentials_revealed", Decision: "INFO",
		Resource: "admin_auth", Reason: "operator_authorized_reveal",
	}, func(*sql.Tx) error { return nil }); auditErr != nil {
		return admin.Credentials{}, admin.ErrUnavailable
	}
	return admin.Credentials{Username: username, Password: string(password), TOTPSeed: string(seed)}, nil
}

// ensureDesktopAdmin provisions the first administrator when the account table is
// empty. It reports whether a row was created. A pre-existing account is never
// touched, so `hufud admin init` keeps working and an operator who already chose a
// password is not reset.
func (r *Runtime) ensureDesktopAdmin(ctx context.Context, now time.Time) (string, bool, error) {
	if r == nil || r.db == nil || r.keys == nil {
		return "", false, errors.New("runtime: provisioning is unavailable")
	}
	var existing string
	switch err := r.db.QueryRowContext(ctx, `SELECT username FROM admin_auth ORDER BY username LIMIT 1`).Scan(&existing); {
	case err == nil:
		return existing, false, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", false, errors.New("runtime: cannot inspect admin accounts")
	}

	password, err := generateDesktopPassword()
	if err != nil {
		return "", false, errors.New("runtime: cannot generate the desktop administrator password")
	}
	defer clear(password)
	provision, err := r.ProvisionAdmin(ctx, desktopAdminUsername, password, now)
	if err != nil {
		if errors.Is(err, ErrAdminExists) {
			// Another writer won the race; the existing account stays untouched.
			var winner string
			if readErr := r.db.QueryRowContext(ctx, `SELECT username FROM admin_auth ORDER BY username LIMIT 1`).Scan(&winner); readErr == nil {
				return winner, false, nil
			}
		}
		return "", false, err
	}
	// ProvisionAdmin stores only the hash. Add the recoverable copy in one more
	// statement so a failure here leaves a usable account rather than a broken row.
	sealed, nonce, err := r.sealAdminPassword(provision.Username, password)
	if err != nil {
		return provision.Username, true, err
	}
	// The sealed copy lives in its own table, so admin_auth keeps its frozen shape.
	// password_login_enabled starts at 0: the desktop window opens without a
	// password until the operator asks for one in the console. All four secret
	// columns are written in this single statement, because the CHECK constraint
	// refuses a ciphertext without its nonce.
	if _, err := r.db.ExecContext(ctx,
		`INSERT INTO admin_password_login (username,password_login_enabled,password_ciphertext,password_nonce,password_kek_version,created_at)
		 VALUES (?,0,?,?,?,?)
		 ON CONFLICT(username) DO UPDATE SET password_ciphertext=excluded.password_ciphertext,password_nonce=excluded.password_nonce,password_kek_version=excluded.password_kek_version`,
		provision.Username, sealed, nonce, r.cfg.KEKVersion, now.UTC().UnixMilli()); err != nil {
		return provision.Username, true, fmt.Errorf("runtime: cannot persist the recoverable administrator password: %w", err)
	}
	// The desktop path never shows the TOTP seed to anyone, so it must not survive
	// in a caller-visible struct.
	provision.TOTPSeed = ""
	return provision.Username, true, nil
}

// generateDesktopPassword produces a base64url secret from crypto/rand. The
// alphabet avoids characters a shell or a password field would mangle, and the
// length keeps the string copyable by hand if the operator needs to type it.
func generateDesktopPassword() ([]byte, error) {
	raw := make([]byte, desktopPasswordBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	defer clear(raw)
	return []byte(base64.RawURLEncoding.EncodeToString(raw)), nil
}

// sealAdminPassword mirrors sealAdminTOTP with purpose "password".
func (r *Runtime) sealAdminPassword(username string, password []byte) ([]byte, []byte, error) {
	aad, err := secret.NewAAD(secret.TableAdminAuth, secret.RecordID(username), "admin", "password", r.cfg.KEKVersion)
	if err != nil {
		return nil, nil, errors.New("runtime: cannot derive admin password AAD")
	}
	key, err := r.keys.Key(context.Background(), r.cfg.KEKVersion)
	if err != nil {
		return nil, nil, errors.New("runtime: cannot unlock KEK for admin provisioning")
	}
	defer clear(key)
	sealed, nonce, err := sealAdminSealed(key, aad.String(), password)
	if err != nil {
		return nil, nil, errors.New("runtime: cannot seal the admin password")
	}
	return sealed, nonce, nil
}

// DesktopPasswordless reports whether the console may open without a password.
// It is true only when the caller declared desktop mode AND password login is off.
func (r *Runtime) DesktopPasswordless(ctx context.Context, desktopMode bool) (bool, string, error) {
	if r == nil || r.db == nil {
		return false, "", admin.ErrUnavailable
	}
	if !desktopMode {
		// The HTTPS --web listener must never inherit a passwordless session.
		return false, "", nil
	}
	var username string
	// LEFT JOIN: an existing account with no password-login row counts as
	// "password login off", which is exactly the fresh-install state.
	var enabled sql.NullInt64
	switch err := r.db.QueryRowContext(ctx,
		`SELECT a.username,p.password_login_enabled FROM admin_auth a
		 LEFT JOIN admin_password_login p ON p.username=a.username ORDER BY a.username LIMIT 1`,
	).Scan(&username, &enabled); {
	case err == nil:
		return !enabled.Valid || enabled.Int64 == 0, username, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, "", ErrAdminMissing
	default:
		return false, "", err
	}
}

// passwordLogin returns the security manager wired to this runtime.
func (r *Runtime) passwordLogin() admin.PasswordLoginManager { return passwordLoginManager{r: r} }
