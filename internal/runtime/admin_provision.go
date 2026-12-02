// admin_provision.go owns the first-admin bootstrap path.
//
// Threat model: the operator running `hufud admin init` already holds local DB
// and KEK access, so this is a provisioning tool, not a public registration API.
// It therefore never accepts a password on the command line (that would land in
// shell history and process listings), never writes the password or TOTP seed
// into any log, and refuses to overwrite an existing account.
package runtime

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/secret"
)

// AdminProvision describes the credentials created by the bootstrap step.
// Password and TOTPSeed never leave this struct: the caller prints the seed to
// the operator exactly once and must not persist it anywhere else.
type AdminProvision struct {
	Username string
	TOTPSeed string
}

// ErrAdminExists reports that the database already holds an admin account.
var ErrAdminExists = errors.New("runtime: an admin account already exists")

// ProvisionAdmin creates the first administrator account.
//
// The password is hashed with the same Argon2id PHC construction the login path
// verifies, and the TOTP seed is sealed with the same AES-256-GCM AAD the
// decryptor uses, so a provisioned account is indistinguishable from any other
// account at login time.
func (r *Runtime) ProvisionAdmin(ctx context.Context, username string, password []byte, now time.Time) (AdminProvision, error) {
	if r == nil || r.db == nil || r.keys == nil {
		return AdminProvision{}, errors.New("runtime: provisioning is unavailable")
	}
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 255 || strings.ContainsAny(username, "\x00\r\n") {
		return AdminProvision{}, errors.New("runtime: invalid admin username")
	}
	if len(password) == 0 {
		return AdminProvision{}, errors.New("runtime: an admin password is required")
	}
	// Hash and wipe a private copy. The caller's buffer is left intact: a
	// provisioning helper must not clear memory it does not own, because the
	// caller may still be using it (for example to verify the new account).
	hashed := make([]byte, len(password))
	copy(hashed, password)
	defer clear(hashed)
	// Refuse to clobber an existing account: overwriting the only administrator
	// would silently lock the operator out of an already-configured service.
	var existing string
	switch err := r.db.QueryRowContext(ctx, `SELECT username FROM admin_auth LIMIT 1`).Scan(&existing); {
	case err == nil:
		return AdminProvision{}, fmt.Errorf("%w: %q", ErrAdminExists, existing)
	case !errors.Is(err, sql.ErrNoRows):
		return AdminProvision{}, errors.New("runtime: cannot inspect admin accounts")
	}

	hash, err := admin.HashPassword(hashed)
	if err != nil {
		return AdminProvision{}, errors.New("runtime: cannot hash admin password")
	}

	// 20 random bytes is the RFC 4226 recommended SHA-1 seed length.
	seedBytes := make([]byte, 20)
	if _, err := rand.Read(seedBytes); err != nil {
		return AdminProvision{}, errors.New("runtime: cannot generate TOTP seed")
	}
	seed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seedBytes)
	clear(seedBytes)

	ciphertext, nonce, err := r.sealAdminTOTP(username, seed)
	if err != nil {
		return AdminProvision{}, err
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return AdminProvision{}, errors.New("runtime: cannot generate admin id")
	}
	id := "admin-" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(idBytes)

	if _, err := r.db.ExecContext(ctx,
		`INSERT INTO admin_auth(id,username,password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version,passkey_cred_json,locked_until,updated_at) VALUES(?,?,?,?,?,?,NULL,0,?)`,
		id, username, hash, ciphertext, nonce, r.cfg.KEKVersion, now.UTC().UnixMilli()); err != nil {
		return AdminProvision{}, errors.New("runtime: cannot persist admin account")
	}
	return AdminProvision{Username: username, TOTPSeed: seed}, nil
}

// sealAdminTOTP mirrors sqlTOTPDecryptor: identical table, record, principal,
// purpose and KEK version, so the login path can open what this seals.
func (r *Runtime) sealAdminTOTP(username, seed string) ([]byte, []byte, error) {
	aad, err := secret.NewAAD(secret.TableAdminAuth, secret.RecordID(username), "admin", "totp", r.cfg.KEKVersion)
	if err != nil {
		return nil, nil, errors.New("runtime: cannot derive admin TOTP AAD")
	}
	key, err := r.keys.Key(context.Background(), r.cfg.KEKVersion)
	if err != nil {
		return nil, nil, errors.New("runtime: cannot unlock KEK for admin provisioning")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errors.New("runtime: cannot initialize cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errors.New("runtime: cannot initialize GCM")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, errors.New("runtime: cannot generate TOTP nonce")
	}
	plain := []byte(seed)
	defer clear(plain)
	return aead.Seal(nil, nonce, plain, []byte(aad.String())), nonce, nil
}
