// First-admin provisioning shares one transaction across CLI, web, and desktop.
// Credentials never enter logs or audit events.
package runtime

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/secret"
)

// AdminProvision contains the account name and, for local CLI provisioning,
// the newly generated seed. The CLI delivers it to the operator once.
type AdminProvision struct {
	Username string
	TOTPSeed string
}

var (
	ErrAdminExists              = errors.New("runtime: an admin account already exists")
	ErrBootstrapInvalidPassword = errors.New("runtime: an admin password of 1 to 4096 bytes is required")
	ErrBootstrapInvalidSeed     = errors.New("runtime: invalid admin TOTP seed")
)

// ProvisionAdmin creates the first account with password login and explicitly
// required TOTP. The ordinary installer instead uses ProvisionPasswordAdmin.
func (r *Runtime) ProvisionAdmin(ctx context.Context, username string, password []byte, now time.Time) (AdminProvision, error) {
	seed, err := newAdminTOTPSeed()
	if err != nil {
		return AdminProvision{}, err
	}
	if err := r.provisionAdmin(ctx, username, password, seed, true, true, now); err != nil {
		return AdminProvision{}, err
	}
	return AdminProvision{Username: strings.TrimSpace(username), TOTPSeed: seed}, nil
}

// ProvisionPasswordAdmin creates the first account with TOTP available but off.
func (r *Runtime) ProvisionPasswordAdmin(ctx context.Context, username string, password []byte, now time.Time) (AdminProvision, error) {
	seed, err := newAdminTOTPSeed()
	if err != nil {
		return AdminProvision{}, err
	}
	if err := r.provisionAdmin(ctx, username, password, seed, true, false, now); err != nil {
		return AdminProvision{}, err
	}
	return AdminProvision{Username: strings.TrimSpace(username)}, nil
}

func newAdminTOTPSeed() (string, error) {
	var raw [20]byte // RFC 4226 recommends a 160-bit SHA-1 seed.
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errors.New("runtime: cannot generate TOTP seed")
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:]), nil
}

func (r *Runtime) provisionAdmin(ctx context.Context, username string, password []byte, seed string, passwordLogin, requireTOTP bool, now time.Time) error {
	if r == nil || r.db == nil || r.keys == nil || r.writer == nil {
		return errors.New("runtime: provisioning is unavailable")
	}
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 255 || strings.ContainsAny(username, "\x00\r\n") {
		return errors.New("runtime: invalid admin username")
	}
	if len(password) == 0 || len(password) > 4096 || len(strings.TrimSpace(string(password))) == 0 {
		return ErrBootstrapInvalidPassword
	}
	if exists, err := r.adminExists(ctx); err != nil {
		return err
	} else if exists {
		return ErrAdminExists
	}

	hash, err := admin.HashPassword(password)
	if err != nil {
		return errors.New("runtime: cannot hash admin password")
	}
	ciphertext, nonce, err := r.sealAdminTOTP(username, seed)
	if err != nil {
		return err
	}
	sealedPassword, passwordNonce, err := r.sealAdminPassword(username, password)
	if err != nil {
		return err
	}
	var rawID [16]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return errors.New("runtime: cannot generate admin id")
	}
	id := "admin-" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawID[:])
	when := now.UTC().UnixMilli()
	_, err = r.writer.Transact(ctx, r.db, audit.Event{
		ActorType: "admin", Action: "admin.provisioned", Decision: "INFO", Resource: "admin_auth", Reason: "initial_setup",
	}, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO admin_auth(id,username,password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version,passkey_cred_json,locked_until,updated_at,totp_required)
			SELECT ?,?,?,?,?,?,NULL,0,?,? WHERE NOT EXISTS (SELECT 1 FROM admin_auth)`,
			id, username, hash, ciphertext, nonce, r.cfg.KEKVersion, when, requireTOTP)
		if err != nil {
			return err
		}
		if affected, err := result.RowsAffected(); err != nil {
			return err
		} else if affected == 0 {
			return ErrAdminExists
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO admin_password_login
			(username,password_login_enabled,password_ciphertext,password_nonce,password_kek_version,created_at) VALUES (?,?,?,?,?,?)`,
			username, passwordLogin, sealedPassword, passwordNonce, r.cfg.KEKVersion, when)
		return err
	})
	return err
}

func (r *Runtime) adminExists(ctx context.Context) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM admin_auth)`).Scan(&exists)
	return exists, err
}

// sealAdminTOTP uses the same AAD as sqlTOTPDecryptor.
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
	plain := []byte(seed)
	defer clear(plain)
	return sealAdminSealed(key, aad.String(), plain)
}
