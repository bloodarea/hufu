// admin_password_login_schema_test.go pins the additive 002 migration.
//
// Migration 002 creates a separate table rather than altering the frozen
// admin_auth definition, because the migrator replays every embedded file on
// each boot and SQLite refuses a second ALTER TABLE ADD COLUMN. This test states
// the properties the rest of the system relies on: the table exists after
// migration, password login defaults to disabled, and a sealed envelope is
// all-or-nothing so a half-written row cannot be mistaken for a readable secret.
package sqlite_test

import (
	"testing"

	store "github.com/bloodarea/hufu/internal/store/sqlite"
)

// TestAdminPasswordLoginTableIsCreatedAdditively proves the 002 table exists and
// carries the defaults the passwordless-desktop behaviour depends on.
func TestAdminPasswordLoginTableIsCreatedAdditively(t *testing.T) {
	db := openTestDB(t)
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, table := range []string{"admin_password_login"} {
		if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table); got != 1 {
			t.Fatalf("additive table %s missing after migration", table)
		}
	}
	// The frozen baseline must remain untouched by this addition.
	for _, table := range []string{"meta_config", "admin_auth", "providers", "devices", "device_bind_requests", "policies", "active_credentials", "audit_logs"} {
		if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table); got != 1 {
			t.Errorf("frozen table %s disappeared", table)
		}
	}

	// Seed an administrator, then prove the default row state is "disabled".
	mustExec(t, db, `INSERT INTO admin_auth(id,username,password_hash,locked_until,updated_at) VALUES('a1','admin','$argon2id$v=19$m=65536,t=3,p=2$c2Fsc2Fsc2Fsc2Fs$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNo',0,1)`)
	mustExec(t, db, `INSERT INTO admin_password_login(username) VALUES('admin')`)
	if got := scalarInt(t, db, `SELECT password_login_enabled FROM admin_password_login WHERE username='admin'`); got != 0 {
		t.Fatalf("password_login_enabled default = %d, want 0 (password login off)", got)
	}

	// A sealed copy is all-or-nothing: ciphertext without its nonce must be refused.
	if _, err := db.Exec(`UPDATE admin_password_login SET password_ciphertext=x'00' WHERE username='admin'`); err == nil {
		t.Fatal("ciphertext without a nonce was accepted; the envelope CHECK did not fire")
	}
	// A nonce of the wrong length must also be refused.
	if _, err := db.Exec(`UPDATE admin_password_login SET password_ciphertext=x'00', password_nonce=x'0011' WHERE username='admin'`); err == nil {
		t.Fatal("a non-12-byte nonce was accepted")
	}
	// The valid shape must still be accepted, so the CHECK is not simply rejecting writes.
	if _, err := db.Exec(`UPDATE admin_password_login SET password_ciphertext=x'0011', password_nonce=x'00112233445566778899aabb', password_kek_version=1 WHERE username='admin'`); err != nil {
		t.Fatalf("a well-formed envelope was refused: %v", err)
	}

	// Deleting the administrator must cascade, or the table would retain orphans.
	if _, err := db.Exec(`DELETE FROM admin_auth WHERE username='admin'`); err != nil {
		t.Fatalf("delete administrator: %v", err)
	}
	if got := scalarInt(t, db, `SELECT count(*) FROM admin_password_login`); got != 0 {
		t.Fatalf("admin_password_login rows=%d after cascade, want 0", got)
	}
	t.Log("EVIDENCE: 002 table exists, defaults to disabled, enforces a 12-byte all-or-nothing envelope and cascades on administrator removal")
}

// TestMigrateReplayKeepsAdditiveTableStable runs the migration twice, which is
// exactly what Open plus runtime.open do on every boot.
func TestMigrateReplayKeepsAdditiveTableStable(t *testing.T) {
	db := openTestDB(t)
	for i := 1; i <= 3; i++ {
		if err := store.Migrate(t.Context(), db); err != nil {
			t.Fatalf("migrate pass %d: %v", i, err)
		}
		if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='admin_password_login'`); got != 1 {
			t.Fatalf("pass %d: admin_password_login count=%d, want 1 (replay must not re-create or drop it)", i, got)
		}
	}
	t.Log("EVIDENCE: three consecutive migrations leave the additive table present exactly once")
}
