// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；只用 t.TempDir 内独立数据库。
// 夹具均为运行时随机生成的合成密钥与占位密文，不含任何真实凭据。
package sqlite_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/bloodarea/hufu/internal/secret"
	store "github.com/bloodarea/hufu/internal/store/sqlite"
)

type fixedKeys struct {
	version uint32
	key     []byte
}

func (k fixedKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if version != k.version {
		return nil, secret.ErrUnsupportedKeyVersion
	}
	return append([]byte(nil), k.key...), nil
}

type versionedKeys map[uint32][]byte

func (v versionedKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, ok := v[version]
	if !ok {
		return nil, secret.ErrUnsupportedKeyVersion
	}
	return append([]byte(nil), key...), nil
}

func randomKey(t *testing.T) []byte {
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

func directOpen(t *testing.T, key []byte, aad secret.AAD, ciphertext, nonce []byte) []byte {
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
		t.Fatalf("open direct seal: %v", err)
	}
	return plain
}

func TestKEKRotationMovesThreeFamiliesAndAudits(t *testing.T) {
	db := openTestDB(t)
	oldKey, newKey := randomKey(t), randomKey(t)
	keys := versionedKeys{1: oldKey, 2: newKey}

	const providerID = "provider-fixture"
	mustExec(t, db, `INSERT INTO providers (id,name,kind,created_at,updated_at) VALUES (?,?, 'genericgit',1,1)`, providerID, "fixture")
	providerAAD, err := secret.NewAAD(secret.TableProviders, secret.RecordID(providerID), secret.PrincipalID(providerID), "credential", 1)
	if err != nil {
		t.Fatal(err)
	}
	plainCredential := []byte("synthetic-credential-material")
	envelope, err := secret.Encrypt(t.Context(), fixedKeys{version: 1, key: oldKey}, providerAAD, plainCredential)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `UPDATE providers SET dek_wrapped=?,dek_wrapped_nonce=?,secrets_ciphertext=?,secrets_nonce=?,crypto_version=?,kek_version=? WHERE id=?`,
		envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce, envelope.CryptoVersion, envelope.KEKVersion, providerID)

	mustExec(t, db, `INSERT INTO admin_auth (id,username,password_hash,locked_until,updated_at) VALUES ('a1','admin','$argon2id$placeholder',0,1)`)
	totpAAD, err := secret.NewAAD(secret.TableAdminAuth, "admin", "admin", "totp", 1)
	if err != nil {
		t.Fatal(err)
	}
	totpCiphertext, totpNonce := directSeal(t, oldKey, totpAAD, []byte("JBSWY3DPEHPK3PXP"))
	mustExec(t, db, `UPDATE admin_auth SET totp_secret_ciphertext=?,totp_nonce=?,totp_kek_version=1 WHERE username='admin'`, totpCiphertext, totpNonce)

	mustExec(t, db, `INSERT INTO admin_password_login (username,password_login_enabled,created_at) VALUES ('admin',1,1)`)
	passwordAAD, err := secret.NewAAD(secret.TableAdminAuth, "admin", "admin", "password", 1)
	if err != nil {
		t.Fatal(err)
	}
	passwordCiphertext, passwordNonce := directSeal(t, oldKey, passwordAAD, []byte("synthetic-desktop-password"))
	mustExec(t, db, `UPDATE admin_password_login SET password_ciphertext=?,password_nonce=?,password_kek_version=1 WHERE username='admin'`, passwordCiphertext, passwordNonce)

	result, err := store.RotateKEK(t.Context(), db, store.KEKRotation{OldKeys: keys, NewKeys: keys, TargetVersion: 2, BatchSize: 2})
	if err != nil {
		t.Fatalf("RotateKEK: %v", err)
	}
	if result.FromVersion != 1 || result.ToVersion != 2 {
		t.Fatalf("unexpected version transition %d -> %d", result.FromVersion, result.ToVersion)
	}
	if result.ProvidersRewrapped != 1 || result.AdminTOTPRewrapped != 1 || result.AdminLoginSealsRewrapped != 1 {
		t.Fatalf("unexpected rewrap counts: %+v", result)
	}

	var version int
	if err := db.QueryRowContext(t.Context(), `SELECT kek_version FROM providers WHERE id=?`, providerID).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 2 {
		t.Fatalf("provider kek_version = %d, want 2", version)
	}
	var wrapped, wrappedNonce, ciphertext, nonce []byte
	if err := db.QueryRowContext(t.Context(),
		`SELECT dek_wrapped,dek_wrapped_nonce,secrets_ciphertext,secrets_nonce FROM providers WHERE id=?`, providerID).
		Scan(&wrapped, &wrappedNonce, &ciphertext, &nonce); err != nil {
		t.Fatal(err)
	}
	rotated := secret.Envelope{WrappedDEK: wrapped, WrappedDEKNonce: wrappedNonce, Ciphertext: ciphertext,
		Nonce: nonce, KEKVersion: 2, CryptoVersion: secret.CryptoVersionV1}
	newProviderAAD, err := providerAAD.WithKEKVersion(2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := secret.Decrypt(t.Context(), fixedKeys{version: 2, key: newKey}, newProviderAAD, rotated)
	if err != nil || !bytes.Equal(got, plainCredential) {
		t.Fatalf("rotated provider credential did not round-trip: %v", err)
	}
	if _, err := secret.Decrypt(t.Context(), fixedKeys{version: 2, key: oldKey}, newProviderAAD, rotated); !errors.Is(err, secret.ErrAuthentication) {
		t.Fatalf("old KEK still opens the rotated provider row: %v", err)
	}

	// admin_auth TOTP
	var totpVersion int
	var newTOTPCipher, newTOTPNonce []byte
	if err := db.QueryRowContext(t.Context(),
		`SELECT totp_kek_version,totp_secret_ciphertext,totp_nonce FROM admin_auth WHERE username='admin'`).
		Scan(&totpVersion, &newTOTPCipher, &newTOTPNonce); err != nil {
		t.Fatal(err)
	}
	if totpVersion != 2 {
		t.Fatalf("admin_auth totp_kek_version = %d, want 2", totpVersion)
	}
	newTOTPAAD, err := totpAAD.WithKEKVersion(2)
	if err != nil {
		t.Fatal(err)
	}
	if plain := directOpen(t, newKey, newTOTPAAD, newTOTPCipher, newTOTPNonce); !bytes.Equal(plain, []byte("JBSWY3DPEHPK3PXP")) {
		t.Fatalf("rotated TOTP seed changed: %q", plain)
	}
	if !bytes.Equal(newTOTPCipher, totpCiphertext) && len(newTOTPNonce) != secret.NonceSize {
		t.Fatal("rotated TOTP nonce has the wrong size")
	}

	// admin_password_login
	var passwordVersion int
	var newPasswordCipher, newPasswordNonce []byte
	if err := db.QueryRowContext(t.Context(),
		`SELECT password_kek_version,password_ciphertext,password_nonce FROM admin_password_login WHERE username='admin'`).
		Scan(&passwordVersion, &newPasswordCipher, &newPasswordNonce); err != nil {
		t.Fatal(err)
	}
	if passwordVersion != 2 {
		t.Fatalf("password_kek_version = %d, want 2", passwordVersion)
	}
	newPasswordAAD, err := passwordAAD.WithKEKVersion(2)
	if err != nil {
		t.Fatal(err)
	}
	if plain := directOpen(t, newKey, newPasswordAAD, newPasswordCipher, newPasswordNonce); !bytes.Equal(plain, []byte("synthetic-desktop-password")) {
		t.Fatalf("rotated password changed: %q", plain)
	}

	// authority row
	active, found, err := store.ActiveKEKVersion(t.Context(), db)
	if err != nil || !found || active != 2 {
		t.Fatalf("ActiveKEKVersion = %d found=%v err=%v, want 2/true", active, found, err)
	}

	// audit row, appended and non-empty of key material
	var action, reason string
	if err := db.QueryRowContext(t.Context(),
		`SELECT action,reason FROM audit_logs WHERE action=? ORDER BY id DESC LIMIT 1`, store.KEKAuditAction).
		Scan(&action, &reason); err != nil {
		t.Fatalf("audit row missing: %v", err)
	}
	for _, material := range [][]byte{oldKey, newKey} {
		if bytes.Contains([]byte(reason), material) || bytes.Contains([]byte(reason), []byte(hex.EncodeToString(material))) {
			t.Fatal("audit reason leaked key material")
		}
	}
	t.Logf("audit: action=%s reason=%q", action, reason)
}

func TestKEKRotationRollsBackOnFailure(t *testing.T) {
	db := openTestDB(t)
	oldKey, newKey := randomKey(t), randomKey(t)
	keys := versionedKeys{1: oldKey, 2: newKey}

	mustExec(t, db, `INSERT INTO providers (id,name,kind,created_at,updated_at) VALUES ('p1','one','genericgit',1,1)`)
	mustExec(t, db, `INSERT INTO providers (id,name,kind,created_at,updated_at) VALUES ('p2','two','genericgit',1,1)`)
	for _, id := range []string{"p1", "p2"} {
		aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", 1)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := secret.Encrypt(t.Context(), fixedKeys{version: 1, key: oldKey}, aad, []byte("payload-"+id))
		if err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, `UPDATE providers SET dek_wrapped=?,dek_wrapped_nonce=?,secrets_ciphertext=?,secrets_nonce=?,kek_version=1 WHERE id=?`,
			envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce, id)
	}

	// A provider row whose ciphertext is unreadable under the "old" key makes the
	// second batch fail after the first batch has already been written.
	mustExec(t, db, `UPDATE providers SET secrets_ciphertext=x'0000000000000000000000000000000000' WHERE id='p2'`)
	before := snapshotEnvelopes(t, db)
	if _, err := store.RotateKEK(t.Context(), db, store.KEKRotation{OldKeys: keys, NewKeys: keys, TargetVersion: 2, BatchSize: 1}); err == nil {
		t.Fatal("rotation accepted an unreadable envelope")
	}
	after := snapshotEnvelopes(t, db)
	if !bytes.Equal(before, after) {
		t.Fatal("failed rotation mutated the database")
	}
	if active, found, err := store.ActiveKEKVersion(t.Context(), db); err != nil || found || active != 0 {
		t.Fatalf("failed rotation recorded an authority version: %d found=%v err=%v", active, found, err)
	}
	var auditRows int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_logs WHERE action=?`, store.KEKAuditAction).Scan(&auditRows); err != nil {
		t.Fatal(err)
	}
	if auditRows != 0 {
		t.Fatalf("failed rotation wrote %d audit rows", auditRows)
	}
}

// snapshotEnvelopes captures every ciphertext-bearing column so a failed
// rotation can be compared byte-for-byte against the pre-flight state.
func snapshotEnvelopes(t *testing.T, db *sql.DB) []byte {
	t.Helper()
	var buffer bytes.Buffer
	rows, err := db.QueryContext(t.Context(),
		`SELECT id,hex(dek_wrapped),hex(dek_wrapped_nonce),hex(secrets_ciphertext),hex(secrets_nonce),kek_version,crypto_version
		 FROM providers ORDER BY id`)
	if err != nil {
		t.Fatalf("snapshot providers: %v", err)
	}
	for rows.Next() {
		var id, wrapped, wrappedNonce, ciphertext, nonce string
		var version, cryptoVersion int
		if err := rows.Scan(&id, &wrapped, &wrappedNonce, &ciphertext, &nonce, &version, &cryptoVersion); err != nil {
			t.Fatalf("scan provider snapshot: %v", err)
		}
		_, _ = fmt.Fprintf(&buffer, "%s|%s|%s|%s|%s|%d|%d\n", id, wrapped, wrappedNonce, ciphertext, nonce, version, cryptoVersion)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		t.Fatalf("iterate provider snapshot: %v", err)
	}
	var config string
	if err := db.QueryRowContext(t.Context(),
		`SELECT coalesce((SELECT value FROM meta_config WHERE key=?),'<absent>')`, store.KEKVersionKey).Scan(&config); err != nil {
		t.Fatalf("snapshot meta_config: %v", err)
	}
	_, _ = fmt.Fprintf(&buffer, "kek=%s\n", config)
	return buffer.Bytes()
}
