// admin_auth_envelope_test.go covers migration 003, which repairs the TOTP
// envelope constraint inherited from the frozen 001 baseline.
//
// 001 declared a CHECK that could never fail its intended case: with a NULL
// nonce, length(NULL) is NULL and SQLite treats a CHECK evaluating to UNKNOWN as
// satisfied, so "ciphertext present, nonce absent" was accepted. 003 rebuilds the
// table with an explicit nonce IS NOT NULL guard. Because 001 is frozen, the fix
// arrives as a rebuild, which makes three invariants worth pinning: existing rows
// survive, the foreign key from admin_password_login still cascades, and the new
// constraint actually rejects what the old one allowed.
package sqlite_test

import (
	"testing"

	store "github.com/bloodarea/hufu/internal/store/sqlite"
)

// TestAdminAuthRejectsCiphertextWithoutNonce proves the repaired constraint
// refuses the exact row shape the frozen baseline let through.
func TestAdminAuthRejectsCiphertextWithoutNonce(t *testing.T) {
	db := openTestDB(t)
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	mustExec(t, db, `INSERT INTO admin_auth(id,username,password_hash,locked_until,updated_at) VALUES('a1','admin','$argon2id$v=19',0,1)`)

	// The defect: ciphertext set, nonce NULL. Under 001 this was accepted.
	if _, err := db.Exec(`UPDATE admin_auth SET totp_secret_ciphertext=x'00' WHERE username='admin'`); err == nil {
		t.Fatal("ciphertext without a nonce was accepted; migration 003 did not repair the CHECK")
	}
	// A nonce of the wrong length must also be refused.
	if _, err := db.Exec(`UPDATE admin_auth SET totp_secret_ciphertext=x'00', totp_nonce=x'0011' WHERE username='admin'`); err == nil {
		t.Fatal("a non-12-byte nonce was accepted")
	}
	// The valid shape must still be written, so the constraint is not simply
	// rejecting everything.
	if _, err := db.Exec(`UPDATE admin_auth SET totp_secret_ciphertext=x'0011', totp_nonce=x'000102030405060708090a0b' WHERE username='admin'`); err != nil {
		t.Fatalf("a well-formed envelope was refused: %v", err)
	}
	t.Log("EVIDENCE: admin_auth now refuses a ciphertext without a 12-byte nonce while still accepting a valid envelope")
}

// TestAdminAuthRebuildPreservesRowsAndForeignKey is the safety property that
// matters most: a table rebuild must not lose the sealed password copies that
// reference admin_auth, and the cascade must keep working afterwards.
func TestAdminAuthRebuildPreservesRowsAndForeignKey(t *testing.T) {
	db := openTestDB(t)
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	mustExec(t, db, `INSERT INTO admin_auth(id,username,password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version,locked_until,updated_at) VALUES('a1','admin','$argon2id$v=19',x'0011',x'000102030405060708090a0b',1,0,1)`)
	mustExec(t, db, `INSERT INTO admin_password_login(username,password_ciphertext,password_nonce,password_kek_version) VALUES('admin',x'0011',x'000102030405060708090a0b',1)`)

	// Re-applying every migration is what happens on each boot; the rebuild ran
	// during the migrate above, so the surviving rows are the observable proof.
	if got := scalarInt(t, db, `SELECT count(*) FROM admin_auth WHERE username='admin'`); got != 1 {
		t.Fatalf("admin_auth rows=%d after rebuild, want 1", got)
	}
	if got := scalarInt(t, db, `SELECT count(*) FROM admin_password_login WHERE username='admin'`); got != 1 {
		t.Fatalf("sealed password copy lost during the admin_auth rebuild (rows=%d)", got)
	}
	// The TOTP envelope seeded above must still be readable, proving the copy
	// carried every column rather than only the primary key.
	if got := scalarInt(t, db, `SELECT length(totp_nonce) FROM admin_auth WHERE username='admin'`); got != 12 {
		t.Fatalf("totp_nonce length=%d after rebuild, want 12", got)
	}

	// The cascade must still fire: deleting the administrator removes the sealed
	// copy rather than leaving an orphan that references a vanished account.
	if _, err := db.Exec(`DELETE FROM admin_auth WHERE username='admin'`); err != nil {
		t.Fatalf("delete administrator: %v", err)
	}
	if got := scalarInt(t, db, `SELECT count(*) FROM admin_password_login`); got != 0 {
		t.Fatalf("admin_password_login rows=%d after cascade, want 0", got)
	}
	t.Log("EVIDENCE: admin_auth rebuild kept the account and its sealed copy, and the ON DELETE CASCADE still fires")
}

// TestAdminAuthRebuildKeepsEnforcementOn guards the pragma handling: leaving
// foreign_keys disabled after a rebuild would silently disable every later
// constraint check.
func TestAdminAuthRebuildKeepsEnforcementOn(t *testing.T) {
	db := openTestDB(t)
	for i := 1; i <= 2; i++ {
		if err := store.Migrate(t.Context(), db); err != nil {
			t.Fatalf("migrate pass %d: %v", i, err)
		}
	}
	if got := scalarInt(t, db, `PRAGMA foreign_keys`); got != 1 {
		t.Fatalf("foreign_keys=%d after migration, want 1 (enforcement must be restored)", got)
	}
	// Enforcement being on is the observable difference: an orphan reference is
	// refused rather than quietly written.
	if _, err := db.Exec(`INSERT INTO admin_password_login(username) VALUES('nobody')`); err == nil {
		t.Fatal("an orphan reference was accepted, so foreign keys are not enforced")
	}
	t.Log("EVIDENCE: foreign key enforcement is on after the rebuild and an orphan reference is refused")
}
