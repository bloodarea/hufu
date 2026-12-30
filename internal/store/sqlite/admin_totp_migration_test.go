// Optional TOTP migration tests keep legacy accounts protected after upgrade.
package sqlite_test

import (
	"testing"

	store "github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/bloodarea/hufu/migrations"
)

func TestOptionalTOTPMigrationKeepsLegacyAccountsProtected(t *testing.T) {
	db := openTestDB(t)
	for _, file := range []string{"001_init.sql", "002_admin_password_login.sql", "003_admin_auth_envelope_check.sql"} {
		raw, err := migrations.Files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, string(raw))
	}
	mustExec(t, db, `PRAGMA user_version=3`)
	mustExec(t, db, `INSERT INTO admin_auth(id,username,password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version,locked_until,updated_at) VALUES('a1','legacy','$argon2id$v=19',x'0011',x'000102030405060708090a0b',1,0,1)`)
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if got := scalarInt(t, db, `SELECT count(*) FROM admin_auth WHERE username='legacy' AND totp_required=1 AND totp_secret_ciphertext=x'0011'`); got != 1 {
		t.Fatal("legacy authenticator policy or envelope changed")
	}
	if _, err := db.Exec(`UPDATE admin_auth SET totp_required=2 WHERE username='legacy'`); err == nil {
		t.Fatal("an invalid policy value was accepted")
	}
}
