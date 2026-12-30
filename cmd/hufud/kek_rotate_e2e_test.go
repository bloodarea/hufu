// kek_rotate_e2e_test.go drives a real rotation through the CLI on a synthetic
// database: three envelope families at v1, a real snapshot, a real re-wrap, then
// proof that the new key opens every row and the old key no longer does. Keys
// are generated at run time and are never written into the repository.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

type cliKeys struct {
	version uint32
	key     []byte
}

func (k cliKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if version != k.version {
		return nil, secret.ErrUnsupportedKeyVersion
	}
	return append([]byte(nil), k.key...), nil
}

func syntheticKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, secret.KEKSize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func directSeal(t *testing.T, key []byte, aad secret.AAD, plaintext []byte) ([]byte, []byte) {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, secret.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nil, nonce, plaintext, []byte(aad.String())), nonce
}

func directOpen(t *testing.T, key []byte, aad secret.AAD, ciphertext, nonce []byte) ([]byte, bool) {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, nonce, ciphertext, []byte(aad.String()))
	if err != nil {
		return nil, false
	}
	return plain, true
}

func seedOperatorDatabase(t *testing.T, database string, oldKey []byte) {
	t.Helper()
	db, err := sqlite.Open(t.Context(), database)
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer db.Close()

	if _, err := db.ExecContext(t.Context(),
		`INSERT INTO providers (id,name,kind,created_at,updated_at) VALUES ('provider-e2e','fixture','genericgit',1,1)`); err != nil {
		t.Fatal(err)
	}
	providerAAD, err := secret.NewAAD(secret.TableProviders, "provider-e2e", "provider-e2e", "credential", 1)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secret.Encrypt(t.Context(), cliKeys{version: 1, key: oldKey}, providerAAD, []byte("synthetic-credential"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(),
		`UPDATE providers SET dek_wrapped=?,dek_wrapped_nonce=?,secrets_ciphertext=?,secrets_nonce=?,kek_version=1 WHERE id='provider-e2e'`,
		envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce); err != nil {
		t.Fatal(err)
	}

	if _, err := db.ExecContext(t.Context(),
		`INSERT INTO admin_auth (id,username,password_hash,locked_until,updated_at) VALUES ('a1','admin','$argon2id$placeholder',0,1)`); err != nil {
		t.Fatal(err)
	}
	totpAAD, err := secret.NewAAD(secret.TableAdminAuth, "admin", "admin", "totp", 1)
	if err != nil {
		t.Fatal(err)
	}
	totpCiphertext, totpNonce := directSeal(t, oldKey, totpAAD, []byte("JBSWY3DPEHPK3PXP"))
	if _, err := db.ExecContext(t.Context(),
		`UPDATE admin_auth SET totp_secret_ciphertext=?,totp_nonce=?,totp_kek_version=1 WHERE username='admin'`,
		totpCiphertext, totpNonce); err != nil {
		t.Fatal(err)
	}

	if _, err := db.ExecContext(t.Context(),
		`INSERT INTO admin_password_login (username,password_login_enabled,created_at) VALUES ('admin',1,1)`); err != nil {
		t.Fatal(err)
	}
	passwordAAD, err := secret.NewAAD(secret.TableAdminAuth, "admin", "admin", "password", 1)
	if err != nil {
		t.Fatal(err)
	}
	passwordCiphertext, passwordNonce := directSeal(t, oldKey, passwordAAD, []byte("synthetic-password"))
	if _, err := db.ExecContext(t.Context(),
		`UPDATE admin_password_login SET password_ciphertext=?,password_nonce=?,password_kek_version=1 WHERE username='admin'`,
		passwordCiphertext, passwordNonce); err != nil {
		t.Fatal(err)
	}
}

func TestKEKRotateEndToEnd(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "hufu.db")
	backup := filepath.Join(dir, "pre-rotation.db")
	oldKeyFile := filepath.Join(dir, "old.key")
	newKeyFile := filepath.Join(dir, "new.key")
	oldKey, newKey := syntheticKey(t), syntheticKey(t)
	if err := os.WriteFile(oldKeyFile, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newKeyFile, newKey, 0o600); err != nil {
		t.Fatal(err)
	}
	seedOperatorDatabase(t, database, oldKey)

	output, err := executeRoot(t, "kek", "rotate",
		"--database", database,
		"--backup", backup,
		"--old-key-file", oldKeyFile,
		"--new-key-file", newKeyFile,
		"--to-version", "2")
	if err != nil {
		t.Fatalf("kek rotate failed: %v\n%s", err, output)
	}
	for _, fragment := range []string{"pre-rotation snapshot", "KEK rotated v1 -> v2", "providers=1", "totp_seals=1", "login_seals=1", "short_handles=0"} {
		if !strings.Contains(output, fragment) {
			t.Fatalf("rotation output is missing %q:\n%s", fragment, output)
		}
	}
	// No key material may appear on the operator's terminal.
	for _, material := range [][]byte{oldKey, newKey} {
		if bytes.Contains([]byte(output), material) {
			t.Fatal("rotation output leaked key material")
		}
	}

	db, err := sqlite.OpenExisting(t.Context(), database, true)
	if err != nil {
		t.Fatalf("open rotated database: %v", err)
	}
	defer db.Close()

	var providerKek int
	var wrapped, wrappedNonce, ciphertext, nonce []byte
	if err := db.QueryRowContext(t.Context(),
		`SELECT kek_version,dek_wrapped,dek_wrapped_nonce,secrets_ciphertext,secrets_nonce FROM providers WHERE id='provider-e2e'`).
		Scan(&providerKek, &wrapped, &wrappedNonce, &ciphertext, &nonce); err != nil {
		t.Fatal(err)
	}
	if providerKek != 2 {
		t.Fatalf("provider kek_version = %d, want 2", providerKek)
	}
	providerAAD, err := secret.NewAAD(secret.TableProviders, "provider-e2e", "provider-e2e", "credential", 2)
	if err != nil {
		t.Fatal(err)
	}
	rotated := secret.Envelope{WrappedDEK: wrapped, WrappedDEKNonce: wrappedNonce, Ciphertext: ciphertext,
		Nonce: nonce, KEKVersion: 2, CryptoVersion: secret.CryptoVersionV1}
	plain, err := secret.Decrypt(t.Context(), cliKeys{version: 2, key: newKey}, providerAAD, rotated)
	if err != nil || !bytes.Equal(plain, []byte("synthetic-credential")) {
		t.Fatalf("new key cannot read the rotated provider credential: %v", err)
	}
	if _, err := secret.Decrypt(t.Context(), cliKeys{version: 2, key: oldKey}, providerAAD, rotated); err == nil {
		t.Fatal("old key still reads the rotated provider credential")
	}

	var totpKek int
	var totpCiphertext, totpNonce []byte
	if err := db.QueryRowContext(t.Context(),
		`SELECT totp_kek_version,totp_secret_ciphertext,totp_nonce FROM admin_auth WHERE username='admin'`).
		Scan(&totpKek, &totpCiphertext, &totpNonce); err != nil {
		t.Fatal(err)
	}
	if totpKek != 2 {
		t.Fatalf("totp_kek_version = %d, want 2", totpKek)
	}
	totpAAD, err := secret.NewAAD(secret.TableAdminAuth, "admin", "admin", "totp", 2)
	if err != nil {
		t.Fatal(err)
	}
	if plain, ok := directOpen(t, newKey, totpAAD, totpCiphertext, totpNonce); !ok || !bytes.Equal(plain, []byte("JBSWY3DPEHPK3PXP")) {
		t.Fatal("new key cannot read the rotated TOTP seed")
	}
	if _, ok := directOpen(t, oldKey, totpAAD, totpCiphertext, totpNonce); ok {
		t.Fatal("old key still reads the rotated TOTP seed")
	}

	var passwordKek int
	var passwordCiphertext, passwordNonce []byte
	if err := db.QueryRowContext(t.Context(),
		`SELECT password_kek_version,password_ciphertext,password_nonce FROM admin_password_login WHERE username='admin'`).
		Scan(&passwordKek, &passwordCiphertext, &passwordNonce); err != nil {
		t.Fatal(err)
	}
	if passwordKek != 2 {
		t.Fatalf("password_kek_version = %d, want 2", passwordKek)
	}
	passwordAAD, err := secret.NewAAD(secret.TableAdminAuth, "admin", "admin", "password", 2)
	if err != nil {
		t.Fatal(err)
	}
	if plain, ok := directOpen(t, newKey, passwordAAD, passwordCiphertext, passwordNonce); !ok || !bytes.Equal(plain, []byte("synthetic-password")) {
		t.Fatal("new key cannot read the rotated password copy")
	}

	active, found, err := sqlite.ActiveKEKVersion(t.Context(), db)
	if err != nil || !found || active != 2 {
		t.Fatalf("kek_active_version = %d found=%v err=%v", active, found, err)
	}
	var auditAction, auditReason string
	if err := db.QueryRowContext(t.Context(),
		`SELECT action,reason FROM audit_logs WHERE action=? ORDER BY id DESC LIMIT 1`, sqlite.KEKAuditAction).
		Scan(&auditAction, &auditReason); err != nil {
		t.Fatalf("audit row missing: %v", err)
	}
	if auditAction != "admin.kek_rotated" {
		t.Fatalf("audit action = %q", auditAction)
	}

	// The snapshot taken before rotation must still open with the OLD key.
	backupDB, err := sqlite.OpenExisting(t.Context(), backup, true)
	if err != nil {
		t.Fatalf("open pre-rotation snapshot: %v", err)
	}
	defer backupDB.Close()
	var backupKek int
	var backupCiphertext, backupNonce []byte
	if err := backupDB.QueryRowContext(t.Context(),
		`SELECT kek_version,secrets_ciphertext,secrets_nonce FROM providers WHERE id='provider-e2e'`).
		Scan(&backupKek, &backupCiphertext, &backupNonce); err != nil {
		t.Fatal(err)
	}
	if backupKek != 1 {
		t.Fatalf("snapshot provider kek_version = %d, want 1", backupKek)
	}
	oldProviderAAD, err := secret.NewAAD(secret.TableProviders, "provider-e2e", "provider-e2e", "credential", 1)
	if err != nil {
		t.Fatal(err)
	}
	var backupWrapped, backupWrappedNonce []byte
	if err := backupDB.QueryRowContext(t.Context(),
		`SELECT dek_wrapped,dek_wrapped_nonce FROM providers WHERE id='provider-e2e'`).
		Scan(&backupWrapped, &backupWrappedNonce); err != nil {
		t.Fatal(err)
	}
	backupEnvelope := secret.Envelope{WrappedDEK: backupWrapped, WrappedDEKNonce: backupWrappedNonce,
		Ciphertext: backupCiphertext, Nonce: backupNonce, KEKVersion: 1, CryptoVersion: secret.CryptoVersionV1}
	if plain, err := secret.Decrypt(t.Context(), cliKeys{version: 1, key: oldKey}, oldProviderAAD, backupEnvelope); err != nil || !bytes.Equal(plain, []byte("synthetic-credential")) {
		t.Fatalf("pre-rotation snapshot is not readable with the old key: %v", err)
	}
}

// TestKEKRotateRefusesPendingBindingsThroughCLI proves the 409-equivalent abort
// surfaces as the dedicated exit code instead of a generic failure.
func TestKEKRotateRefusesPendingBindingsThroughCLI(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "hufu.db")
	backup := filepath.Join(dir, "pre-rotation.db")
	newKeyFile := filepath.Join(dir, "new.key")
	oldKey := syntheticKey(t)
	if err := os.WriteFile(newKeyFile, syntheticKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	seedOperatorDatabase(t, database, oldKey)

	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(database)+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(),
		`INSERT INTO device_bind_requests (id,code_hash,challenge_nonce_hash,pubkey_ed25519,fingerprint,status,expires_at,created_at)
		 VALUES ('req-1',?,?,?, 'synthetic','pending',?,1)`,
		bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), 1<<44); err != nil {
		t.Fatal(err)
	}
	// The old key must come from a file because the configured source is absent
	// in this synthetic environment.
	oldKeyFile := filepath.Join(dir, "old.key")
	if err := os.WriteFile(oldKeyFile, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = executeRoot(t, "kek", "rotate",
		"--database", database,
		"--backup", backup,
		"--old-key-file", oldKeyFile,
		"--new-key-file", newKeyFile,
		"--to-version", "2")
	if err == nil {
		t.Fatal("rotation ran with a pending binding request")
	}
	if code := ExitCode(err); code != exitPendingBinds {
		t.Fatalf("exit code = %d, want pending-bindings (%d): %v", code, exitPendingBinds, err)
	}
	if !strings.Contains(err.Error(), "pending") {
		t.Fatalf("error does not explain the pending-binding block: %v", err)
	}
}
