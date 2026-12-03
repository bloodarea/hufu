// admin_password_login_test.go proves the desktop bootstrap end to end against
// the real runtime: account creation, idempotency, the mode-gated passwordless
// decision, the sealed copy round trip and the absence of plaintext in storage or
// logs.
//
// The regression this protects against is twofold: a brand-new install that still
// demands a manual command, and a --web deployment that silently becomes
// passwordless.
package runtime

import (
	"bytes"
	"context"
	"database/sql"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/secret"
)

// desktopRuntimeConfig mirrors runtimeTestConfig with desktop mode and a captured
// logger, so a test can assert that nothing secret reaches the log stream.
func desktopRuntimeConfig(t *testing.T, desktop bool, logs *bytes.Buffer) Config {
	t.Helper()
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	cfg.DesktopMode = desktop
	if logs != nil {
		cfg.Logger = log.New(logs, "", 0)
	}
	return cfg
}

func openRuntime(t *testing.T, cfg Config) *Runtime {
	t.Helper()
	r, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open runtime: %v", err)
	}
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	return r
}

// TestDesktopModeProvisionsAdministratorOnOpen is the headline behaviour: a fresh
// data directory is usable without running any command.
func TestDesktopModeProvisionsAdministratorOnOpen(t *testing.T) {
	var logs bytes.Buffer
	r := openRuntime(t, desktopRuntimeConfig(t, true, &logs))

	var username string
	var hash string
	var sealed, nonce []byte
	var kekVersion int64
	if err := r.db.QueryRow(`SELECT a.username,a.password_hash,p.password_ciphertext,p.password_nonce,p.password_kek_version
		FROM admin_auth a JOIN admin_password_login p ON p.username=a.username`).Scan(&username, &hash, &sealed, &nonce, &kekVersion); err != nil {
		t.Fatalf("read provisioned account: %v", err)
	}
	if username != desktopAdminUsername {
		t.Fatalf("username=%q", username)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("password hash is not Argon2id PHC: %q", hash)
	}
	if len(nonce) != secret.NonceSize || len(sealed) == 0 || kekVersion != int64(r.cfg.KEKVersion) {
		t.Fatalf("sealed copy invalid: nonce=%d bytes ciphertext=%d version=%d", len(nonce), len(sealed), kekVersion)
	}

	// The sealed copy must open with the documented AAD and must be long enough
	// to be a real generated secret (24 random bytes -> 32 base64url characters).
	plain, err := r.openAdminSealed(username, "password", sealed, nonce, uint32(kekVersion))
	if err != nil {
		t.Fatalf("sealed copy does not open: %v", err)
	}
	defer clear(plain)
	if len(plain) < 24 {
		t.Fatalf("generated password is only %d bytes", len(plain))
	}

	// The password must not appear in any stored column or in the log stream.
	if bytes.Contains(sealed, plain) || strings.Contains(hash, string(plain)) {
		t.Fatal("plaintext password present in stored bytes")
	}
	if strings.Contains(logs.String(), string(plain)) {
		t.Fatal("plaintext password reached the log stream")
	}

	// The TOTP seed is sealed the same way and cannot be opened as a password:
	// the purposes are domain-separated.
	var totpCiphertext, totpNonce []byte
	var totpVersion int64
	if err := r.db.QueryRow(`SELECT totp_secret_ciphertext,totp_nonce,totp_kek_version FROM admin_auth WHERE username=?`, username).Scan(&totpCiphertext, &totpNonce, &totpVersion); err != nil {
		t.Fatalf("read TOTP envelope: %v", err)
	}
	if _, err := r.openAdminSealed(username, "password", totpCiphertext, totpNonce, uint32(totpVersion)); err == nil {
		t.Fatal("TOTP ciphertext opened under the password purpose; AAD is not domain-separated")
	}
	t.Logf("EVIDENCE: desktop open created %q, password_hash=argon2id, sealed password=%d bytes, TOTP opened only under its own purpose, no plaintext in storage or logs", username, len(plain))
}

// TestDesktopProvisioningIsIdempotent protects an already-configured deployment:
// a second launch must not reset the operator's real password.
func TestDesktopProvisioningIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	cfg.DataDir, cfg.DatabasePath, cfg.DesktopMode = dir, dir+"/hufu.db", true

	r := openRuntime(t, cfg)
	var hash string
	if err := r.db.QueryRow(`SELECT password_hash FROM admin_auth WHERE username=?`, desktopAdminUsername).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if err := r.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	again, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer func() { _ = again.Shutdown(context.Background()) }()
	var hash2 string
	if err := again.db.QueryRow(`SELECT password_hash FROM admin_auth WHERE username=?`, desktopAdminUsername).Scan(&hash2); err != nil {
		t.Fatal(err)
	}
	if hash2 != hash {
		t.Fatal("second open replaced the existing administrator password")
	}
	if n := countRows(t, again.db, `SELECT count(*) FROM admin_auth`); n != 1 {
		t.Fatalf("second open created %d accounts", n)
	}
	t.Log("EVIDENCE: second desktop open kept the existing password hash and did not add an account")
}

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count query: %v", err)
	}
	return n
}

// TestWebModeNeverProvisionsOrUnlocks is the mode boundary. The --web listener
// must not create an account implicitly and must never report passwordless entry.
func TestWebModeNeverProvisionsOrUnlocks(t *testing.T) {
	r := openRuntime(t, desktopRuntimeConfig(t, false, nil))
	if n := countRows(t, r.db, `SELECT count(*) FROM admin_auth`); n != 0 {
		t.Fatalf("web mode created %d administrator accounts", n)
	}
	passwordless, username, err := r.DesktopPasswordless(context.Background(), false)
	if err != nil {
		t.Fatalf("web mode passwordless check failed: %v", err)
	}
	if passwordless || username != "" {
		t.Fatalf("web mode reported passwordless=%v user=%q", passwordless, username)
	}
	t.Log("EVIDENCE: web mode created no account and refuses passwordless entry")
}

// TestDesktopPasswordlessDependsOnSwitch walks the switch on a real desktop
// runtime: the gate opens only while password login is off.
func TestDesktopPasswordlessDependsOnSwitch(t *testing.T) {
	r := openRuntime(t, desktopRuntimeConfig(t, true, nil))
	ctx := context.Background()

	allowed, username, err := r.DesktopPasswordless(ctx, true)
	if err != nil || !allowed || username != desktopAdminUsername {
		t.Fatalf("fresh desktop should be passwordless: allowed=%v user=%q err=%v", allowed, username, err)
	}

	if err := r.passwordLogin().SetEnabled(ctx, desktopAdminUsername, true, time.Now()); err != nil {
		t.Fatalf("enable switch: %v", err)
	}
	allowed, _, err = r.DesktopPasswordless(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("desktop stayed passwordless after the operator enabled password login")
	}

	// The web caller is refused regardless of the switch in either direction.
	if allowed, _, _ := r.DesktopPasswordless(ctx, false); allowed {
		t.Fatal("web caller obtained passwordless entry")
	}

	if err := r.passwordLogin().SetEnabled(ctx, desktopAdminUsername, false, time.Now()); err != nil {
		t.Fatalf("disable switch: %v", err)
	}
	if allowed, _, _ := r.DesktopPasswordless(ctx, true); !allowed {
		t.Fatal("desktop did not return to passwordless after disabling")
	}
	t.Log("EVIDENCE: switch on denies desktop passwordless, switch off restores it, web stays denied")
}

// TestRevealRoundTripReadsBothSealedCopies proves the console can hand over a
// complete credential: a password alone cannot satisfy the login ceremony.
func TestRevealRoundTripReadsBothSealedCopies(t *testing.T) {
	r := openRuntime(t, desktopRuntimeConfig(t, true, nil))
	ctx := context.Background()

	manager := r.passwordLogin()
	credentials, err := manager.Reveal(ctx, desktopAdminUsername)
	if err != nil {
		t.Fatalf("reveal: %v", err)
	}
	if credentials.Username != desktopAdminUsername || len(credentials.Password) < 24 || len(credentials.TOTPSeed) < 20 {
		t.Fatalf("reveal payload incomplete: user=%q password=%d seed=%d", credentials.Username, len(credentials.Password), len(credentials.TOTPSeed))
	}

	// The revealed password must be the one the login path accepts.
	var hash string
	if err := r.db.QueryRow(`SELECT password_hash FROM admin_auth WHERE username=?`, desktopAdminUsername).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	verifier := admin.Argon2idVerifier{}
	if err := verifier.VerifyPassword(ctx, hash, []byte(credentials.Password)); err != nil {
		t.Fatalf("revealed password rejected by the real verifier: %v", err)
	}

	// Every reveal writes an audit row, and the row never carries the password.
	event := r.passwordRevealAuditRow(ctx, t)
	if strings.Contains(event, credentials.Password) {
		t.Fatal("audit row contains the plaintext password")
	}
	t.Logf("EVIDENCE: reveal returned password=%d chars and TOTP seed=%d chars, verifier accepted it, audit action recorded", len(credentials.Password), len(credentials.TOTPSeed))
}

// passwordRevealAuditRow reads back the last reveal action string for the
// assertion above. It returns only non-secret metadata.
func (r *Runtime) passwordRevealAuditRow(ctx context.Context, t *testing.T) string {
	t.Helper()
	var action, reason string
	if err := r.db.QueryRowContext(ctx, `SELECT action,reason FROM audit_logs WHERE action LIKE 'admin.credential%' ORDER BY id DESC LIMIT 1`).Scan(&action, &reason); err != nil {
		t.Fatalf("read reveal audit row: %v", err)
	}
	return action + reason
}

// TestStatusFailsClosedWithoutSealedCopy asserts the switch cannot be turned on
// for an account that has no sealed copy, which would otherwise lock the
// operator out permanently.
func TestStatusFailsClosedWithoutSealedCopy(t *testing.T) {
	r := openRuntime(t, desktopRuntimeConfig(t, true, nil))
	ctx := context.Background()
	if _, err := r.db.ExecContext(ctx, `UPDATE admin_password_login SET password_ciphertext=NULL,password_nonce=NULL,password_kek_version=NULL WHERE username=?`, desktopAdminUsername); err != nil {
		t.Fatal(err)
	}
	status, err := r.passwordLogin().Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.Revealable {
		t.Fatal("status reports revealable without a sealed copy")
	}
	if err := r.passwordLogin().SetEnabled(ctx, desktopAdminUsername, true, time.Now()); err == nil {
		t.Fatal("enabling without a sealed copy was accepted")
	}
	t.Log("EVIDENCE: enabling password login without a sealed copy is refused")
}
