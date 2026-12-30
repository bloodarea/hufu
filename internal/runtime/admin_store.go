// admin_store.go adapts the frozen AdminStore and TOTP interfaces to the runtime SQLite schema.
// Persist lockout without shortening active delays; decryption and database failures must deny login and never expose stored secret bytes.
package runtime

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"errors"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/secret"
)

type sqliteAdminStore struct{ db *sql.DB }

func (s sqliteAdminStore) LoadAdmin(ctx context.Context, username string) (admin.AdminRecord, error) {
	var record admin.AdminRecord
	var lockedUntil int64
	var passkeyJSON sql.NullString
	var requireTOTP bool
	err := s.db.QueryRowContext(ctx, `SELECT username,password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version,passkey_cred_json,locked_until,totp_required FROM admin_auth WHERE username=?`, username).Scan(
		&record.Username, &record.PasswordHash, &record.TOTPSecretCiphertext, &record.TOTPNonce, &record.TOTPkekVersion, &passkeyJSON, &lockedUntil, &requireTOTP,
	)
	if err != nil {
		return admin.AdminRecord{}, err
	}
	record.PasswordOnly = !requireTOTP
	if lockedUntil > 0 {
		record.LockedUntil = time.UnixMilli(lockedUntil)
	}
	if passkeyJSON.Valid {
		record.PasskeyCredentialJSON = []byte(passkeyJSON.String)
	}
	return record, nil
}

func (s sqliteAdminStore) SaveLockedUntil(ctx context.Context, username string, until time.Time) error {
	var value int64
	if !until.IsZero() {
		value = until.UnixMilli()
	}
	_, err := s.db.ExecContext(ctx, `UPDATE admin_auth SET locked_until=CASE WHEN ?=0 THEN 0 WHEN locked_until>? THEN locked_until ELSE ? END,updated_at=? WHERE username=?`,
		value, value, value, time.Now().UnixMilli(), username)
	return err
}

type sqlTOTPDecryptor struct{ keys secret.KeyProvider }

func (d sqlTOTPDecryptor) DecryptTOTP(ctx context.Context, record admin.AdminRecord) ([]byte, error) {
	if d.keys == nil || record.TOTPkekVersion <= 0 || len(record.TOTPNonce) != secret.NonceSize || len(record.TOTPSecretCiphertext) == 0 {
		return nil, admin.ErrUnavailable
	}
	key, err := d.keys.Key(ctx, uint32(record.TOTPkekVersion))
	if err != nil {
		return nil, admin.ErrUnavailable
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, admin.ErrUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, admin.ErrUnavailable
	}
	aad, err := secret.NewAAD(secret.TableAdminAuth, secret.RecordID(record.Username), "admin", "totp", uint32(record.TOTPkekVersion))
	if err != nil {
		return nil, admin.ErrUnavailable
	}
	plain, err := aead.Open(nil, record.TOTPNonce, record.TOTPSecretCiphertext, []byte(aad.String()))
	if err != nil {
		return nil, admin.ErrUnavailable
	}
	return plain, nil
}

func isMissingAdmin(err error) bool { return errors.Is(err, sql.ErrNoRows) }
