// admin_provision_test.go proves the bootstrap step creates an account that the
// production login path accepts. Asserting only that a row was inserted would
// miss the real failure mode: a hash or TOTP envelope the verifier cannot open.
package runtime

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TestProvisionAdminCreatesLoginReadyAccount drives the real decryptor and TOTP
// verifier against an account created by ProvisionAdmin.
func TestProvisionAdminCreatesLoginReadyAccount(t *testing.T) {
	r := verificationRuntime(t, false)
	password := []byte("synthetic-bootstrap-password")
	provision, err := r.ProvisionAdmin(t.Context(), "bootstrap-admin", password, time.Now())
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if provision.Username != "bootstrap-admin" || len(provision.TOTPSeed) != 32 {
		t.Fatalf("unexpected provision result: user=%q seedlen=%d", provision.Username, len(provision.TOTPSeed))
	}

	var hash string
	var ciphertext, nonce []byte
	var kekVersion int64
	if err := r.db.QueryRow(`SELECT password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version FROM admin_auth WHERE username='bootstrap-admin'`).Scan(&hash, &ciphertext, &nonce, &kekVersion); err != nil {
		t.Fatalf("read provisioned row: %v", err)
	}
	// The plaintext password must not appear anywhere in the stored hash.
	if strings.Contains(hash, "synthetic-bootstrap-password") || !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("password hash is not Argon2id PHC: %q", hash)
	}
	if len(nonce) != 12 || len(ciphertext) == 0 {
		t.Fatalf("TOTP envelope invalid: nonce=%d bytes ciphertext=%d bytes", len(nonce), len(ciphertext))
	}
	if bytes.Contains(ciphertext, []byte(provision.TOTPSeed)) {
		t.Fatal("TOTP seed stored in plaintext")
	}

	// Verify through the production verifier, not a reimplementation.
	record := admin.AdminRecord{
		Username:             "bootstrap-admin",
		PasswordHash:         hash,
		TOTPSecretCiphertext: ciphertext,
		TOTPNonce:            nonce,
		TOTPkekVersion:       kekVersion,
	}
	now := time.Now()
	code, err := totp.GenerateCodeCustom(provision.TOTPSeed, now, totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifier := admin.EncryptedTOTPVerifier{Decryptor: sqlTOTPDecryptor{keys: r.keys}}
	if err := verifier.VerifyTOTP(t.Context(), record, code, now); err != nil {
		t.Fatalf("provisioned TOTP rejected by the real verifier: %v", err)
	}
	// A wrong code must still fail: proving the positive alone would pass even if
	// verification were a no-op.
	if err := verifier.VerifyTOTP(t.Context(), record, "000000", now); err == nil {
		t.Fatal("verifier accepted an invalid TOTP code")
	}
	passwordVerifier := admin.Argon2idVerifier{}
	if err := passwordVerifier.VerifyPassword(t.Context(), hash, password); err != nil {
		t.Fatalf("provisioned password rejected: %v", err)
	}
	if err := passwordVerifier.VerifyPassword(t.Context(), hash, []byte("wrong-password")); err == nil {
		t.Fatal("verifier accepted an invalid password")
	}
	t.Logf("EVIDENCE: bootstrap account accepted by real Argon2id verifier and real TOTP verifier; invalid password/code still rejected")
}

// TestProvisionAdminRefusesSecondAccount protects the only administrator from
// being silently overwritten, which would lock the operator out.
func TestProvisionAdminRefusesSecondAccount(t *testing.T) {
	r := verificationRuntime(t, false)
	if _, err := r.ProvisionAdmin(t.Context(), "first", []byte("synthetic-first"), time.Now()); err != nil {
		t.Fatalf("first provision: %v", err)
	}
	if _, err := r.ProvisionAdmin(t.Context(), "second", []byte("synthetic-second"), time.Now()); !errors.Is(err, ErrAdminExists) {
		t.Fatalf("second provision error=%v, want ErrAdminExists", err)
	}
	var count int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM admin_auth`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("admin_auth rows=%d, want 1 (no extra account written)", count)
	}
	// The seeded account must remain usable after the refusal.
	var username string
	if err := r.db.QueryRow(`SELECT username FROM admin_auth`).Scan(&username); err != nil || username != "first" {
		t.Fatalf("existing account changed: %q err=%v", username, err)
	}
	t.Log("EVIDENCE: second bootstrap refused with ErrAdminExists and left the first account untouched")
}

// TestProvisionAdminRejectsEmptyPassword keeps a trivially guessable account
// from being created by accident.
func TestProvisionAdminRejectsEmptyPassword(t *testing.T) {
	r := verificationRuntime(t, false)
	if _, err := r.ProvisionAdmin(t.Context(), "admin", nil, time.Now()); err == nil {
		t.Fatal("empty password was accepted")
	}
	var count int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM admin_auth`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("admin_auth rows=%d after rejected provision, want 0", count)
	}
}

// TestProvisionAdminTOTPEnvelopeUsesLoginAAD pins the AAD contract so a future
// change to one side cannot silently desynchronise from the decryptor.
func TestProvisionAdminTOTPEnvelopeUsesLoginAAD(t *testing.T) {
	r := verificationRuntime(t, false)
	provision, err := r.ProvisionAdmin(t.Context(), "aad-admin", []byte("synthetic-aad"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var ciphertext, nonce []byte
	var kekVersion int64
	if err := r.db.QueryRow(`SELECT totp_secret_ciphertext,totp_nonce,totp_kek_version FROM admin_auth WHERE username='aad-admin'`).Scan(&ciphertext, &nonce, &kekVersion); err != nil {
		t.Fatal(err)
	}
	// Decrypt using an independently constructed AAD, exactly as the store does.
	plain, err := sqlTOTPDecryptor{keys: r.keys}.DecryptTOTP(t.Context(), admin.AdminRecord{
		Username:             "aad-admin",
		TOTPSecretCiphertext: ciphertext,
		TOTPNonce:            nonce,
		TOTPkekVersion:       kekVersion,
	})
	if err != nil {
		t.Fatalf("decrypt with production AAD failed: %v", err)
	}
	if string(plain) != provision.TOTPSeed {
		t.Fatal("decrypted seed does not match the printed seed")
	}
	// A different username must not open the envelope: AAD binds the record.
	if _, err := (sqlTOTPDecryptor{keys: r.keys}).DecryptTOTP(t.Context(), admin.AdminRecord{
		Username:             "other-admin",
		TOTPSecretCiphertext: ciphertext,
		TOTPNonce:            nonce,
		TOTPkekVersion:       kekVersion,
	}); err == nil {
		t.Fatal("envelope opened under a different username: AAD is not binding the record")
	}
	t.Log("EVIDENCE: provisioned envelope opens with the login AAD and refuses a different record identity")
}
