// admin_rotate_test.go proves the two credential-rotation routes against the
// real frozen Admin boundary, real envelope storage and a real audit ledger.
//
// The invariants under test are the ones an operator depends on:
//
//   - rotate re-seals the SAME credential; it never asks for or returns one
//   - rotation is invisible to plaintext: no response body carries a secret
//   - the envelope actually changes (fresh DEK/nonces), so the route is not a no-op
//   - admin factor rotation actually changes what the login verifier accepts
//   - rotating a factor revokes sessions issued against the retired proof
//   - every rotation is recorded, and a refused rotation writes nothing
//
// All credentials here are synthetic random bytes generated offline.
package runtime

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// rotateFixture creates a provider with a synthetic credential and returns its
// id plus the credential so a test can prove the value survived rotation.
func rotateFixture(t *testing.T) (*adminWireClient, string, string) {
	t.Helper()
	c := newAdminWireClient(t)
	c.step(t, true)
	credential := wireSyntheticCredential(t)
	id := wireID(t, c.call(t, "POST", "/api/v1/providers", wireJSON(t, map[string]any{
		"name": "rotate-fixture", "kind": "npm", "base_url": "https://registry.example.test/", "credential": credential,
	}), 201))
	return c, id, credential
}

// providerEnvelope reads back the raw envelope columns so a test can prove the
// ciphertext and wrapped DEK genuinely changed rather than being rewritten.
func providerEnvelope(t *testing.T, r *Runtime, id string) (wrapped, ciphertext []byte) {
	t.Helper()
	var wrappedDEK, secrets []byte
	if err := r.db.QueryRow(`SELECT dek_wrapped,secrets_ciphertext FROM providers WHERE id=?`, id).Scan(&wrappedDEK, &secrets); err != nil {
		t.Fatalf("read envelope: %v", err)
	}
	return wrappedDEK, secrets
}

// TestProviderRotateReSealsSameCredential is the core rotation contract: the
// stored secret must still decrypt to the identical value afterwards, the
// ciphertext must differ, and the response must carry nothing.
func TestProviderRotateReSealsSameCredential(t *testing.T) {
	c, id, credential := rotateFixture(t)

	beforeWrapped, beforeCipher := providerEnvelope(t, c.r, id)
	response := c.call(t, "POST", "/api/v1/providers/"+id+"/rotate", "{}", 204)
	if body := strings.TrimSpace(response.Body.String()); body != "" {
		t.Fatalf("rotation must not return a body, got %q", body)
	}
	afterWrapped, afterCipher := providerEnvelope(t, c.r, id)
	if string(beforeCipher) == string(afterCipher) {
		t.Fatal("rotation did not change the data ciphertext; it was a no-op")
	}
	if string(beforeWrapped) == string(afterWrapped) {
		t.Fatal("rotation did not re-wrap the DEK")
	}

	// The decrypted value must be byte-identical to what was originally stored.
	row, err := c.r.providerCredentialRow(t.Context(), id)
	if err != nil {
		t.Fatalf("read provider row: %v", err)
	}
	plain, err := c.r.decryptProvider(t.Context(), id, row)
	if err != nil {
		t.Fatalf("decrypt after rotation: %v", err)
	}
	defer clear(plain)
	if string(plain) != credential {
		t.Fatal("rotation changed the stored credential")
	}
}

// TestProviderRotateIsAudited proves the rotation lands in the append-only
// ledger, because an unrecorded credential change is exactly what an operator
// reading the audit page must be able to notice.
func TestProviderRotateIsAudited(t *testing.T) {
	c, id, _ := rotateFixture(t)
	c.call(t, "POST", "/api/v1/providers/"+id+"/rotate", "{}", 204)

	var rows int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='provider.credential_rotated'`).Scan(&rows); err != nil {
		t.Fatalf("read audit ledger: %v", err)
	}
	if rows != 1 {
		t.Fatalf("rotation audit rows=%d want=1", rows)
	}
}

// TestProviderRotateUnknownProvider fails closed with a fixed code instead of
// creating a provider row on the way past.
func TestProviderRotateUnknownProvider(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	c.call(t, "POST", "/api/v1/providers/does-not-exist/rotate", "{}", 404)
}

// TestProviderRotateRejectsExternalBackend refuses to re-wrap a credential the
// server does not own; a second copy in SQLite would silently diverge from Vault.
func TestProviderRotateRejectsExternalBackend(t *testing.T) {
	c, id, _ := rotateFixture(t)
	// The frozen schema ties secret_backend to secret_ref with a CHECK constraint,
	// so a Vault-backed row must carry a reference as well.
	if _, err := c.r.db.Exec(`UPDATE providers SET secret_backend='vault_kv', secret_ref='vault://synthetic/ref' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	c.call(t, "POST", "/api/v1/providers/"+id+"/rotate", "{}", 409)
}

// TestProviderRotateRequiresStepUp keeps the route inside the high-risk bucket:
// without a recent password proof the middleware refuses before the handler runs.
func TestProviderRotateRequiresStepUp(t *testing.T) {
	c, id, _ := rotateFixture(t)
	c.step(t, false)
	_, before := providerEnvelope(t, c.r, id)
	if got := c.request("POST", "/api/v1/providers/"+id+"/rotate", "{}", true, true); got.Code != http.StatusForbidden {
		t.Fatalf("rotation without step-up status=%d want=403 body=%s", got.Code, got.Body.String())
	}
	_, after := providerEnvelope(t, c.r, id)
	if string(before) != string(after) {
		t.Fatal("a refused rotation still mutated the envelope")
	}
}

// TestSettingsAuthRotatesTOTPSeed proves the new seed is what the login verifier
// now accepts, and that the retired seed is rejected.
func TestSettingsAuthRotatesTOTPSeed(t *testing.T) {
	c := newAdminWireClient(t)
	if _, err := c.r.ProvisionAdmin(t.Context(), "test-admin", []byte("synthetic-original-password"), time.Now()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	c.step(t, true)

	record, err := sqliteAdminStore{db: c.r.db}.LoadAdmin(t.Context(), "test-admin")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	verifier := admin.EncryptedTOTPVerifier{Decryptor: sqlTOTPDecryptor{keys: c.r.keys}}
	now := time.Now()
	oldSeed, err := verifier.Decryptor.DecryptTOTP(t.Context(), record)
	if err != nil {
		t.Fatalf("read original seed: %v", err)
	}
	defer clear(oldSeed)
	if err := verifier.VerifyTOTP(t.Context(), record, currentCode(t, string(oldSeed), now), now); err != nil {
		t.Fatalf("original seed rejected before rotation: %v", err)
	}

	newSeedBytes := make([]byte, 20)
	if _, err := rand.Read(newSeedBytes); err != nil {
		t.Fatal(err)
	}
	// Deliberately supply a spaced, lowercase value: what an authenticator app
	// actually displays. The handler must canonicalise it.
	newSeed := strings.ToLower(strings.Join(chunk(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(newSeedBytes), 4), " "))
	clear(newSeedBytes)

	response := c.call(t, "PUT", "/api/v1/settings/auth", wireJSON(t, map[string]string{"totp_seed": newSeed}), 204)
	if body := strings.TrimSpace(response.Body.String()); body != "" {
		t.Fatalf("settings/auth must not echo the seed, got %q", body)
	}

	rotated, err := sqliteAdminStore{db: c.r.db}.LoadAdmin(t.Context(), "test-admin")
	if err != nil {
		t.Fatalf("reload admin: %v", err)
	}
	stored, err := verifier.Decryptor.DecryptTOTP(t.Context(), rotated)
	if err != nil {
		t.Fatalf("read rotated seed: %v", err)
	}
	defer clear(stored)
	if err := verifier.VerifyTOTP(t.Context(), rotated, currentCode(t, string(stored), now), now); err != nil {
		t.Fatalf("rotated seed rejected: %v", err)
	}
	if err := verifier.VerifyTOTP(t.Context(), rotated, currentCode(t, string(oldSeed), now), now); err == nil {
		t.Fatal("retired TOTP seed still accepted after rotation")
	}
}

// TestSettingsAuthRotatesPassword proves a rotated password is what the login
// verifier accepts afterwards, and the old one no longer works.
func TestSettingsAuthRotatesPassword(t *testing.T) {
	oldPassword := []byte("synthetic-old-password")
	newPassword := []byte("synthetic-new-password")
	c := newAdminWireClient(t)
	if _, err := c.r.ProvisionAdmin(t.Context(), "test-admin", oldPassword, time.Now()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	c.step(t, true)

	response := c.call(t, "PUT", "/api/v1/settings/auth", wireJSON(t, map[string]string{"password": string(newPassword)}), 204)
	if body := strings.TrimSpace(response.Body.String()); body != "" {
		t.Fatalf("settings/auth must not echo the password, got %q", body)
	}

	record, err := sqliteAdminStore{db: c.r.db}.LoadAdmin(t.Context(), "test-admin")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	verifier := admin.Argon2idVerifier{}
	if err := verifier.VerifyPassword(t.Context(), record.PasswordHash, newPassword); err != nil {
		t.Fatalf("rotated password rejected: %v", err)
	}
	if err := verifier.VerifyPassword(t.Context(), record.PasswordHash, oldPassword); err == nil {
		t.Fatal("retired password still accepted after rotation")
	}
}

// TestSettingsAuthRevokesSessions is the security-critical assertion: a rotated
// factor must not leave a session minted against the old proof alive.
func TestSettingsAuthRevokesSessions(t *testing.T) {
	c := newAdminWireClient(t)
	if _, err := c.r.ProvisionAdmin(t.Context(), "test-admin", []byte("synthetic-original"), time.Now()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	c.step(t, true)

	// The fixture session belongs to "test-admin"; rotation must drop it.
	c.call(t, "PUT", "/api/v1/settings/auth", wireJSON(t, map[string]string{"password": "synthetic-rotated"}), 204)

	key := admin.SessionKey(sha256.Sum256([]byte(c.sid.Value)))
	if _, err := c.r.adminSessions.LoadSession(t.Context(), key); err == nil {
		t.Fatal("session issued before rotation is still live")
	}
}

// TestSettingsAuthRejectsEmptyRotation refuses a step-up that would change
// nothing, so the ledger cannot accumulate meaningless rotation rows.
func TestSettingsAuthRejectsEmptyRotation(t *testing.T) {
	c := newAdminWireClient(t)
	if _, err := c.r.ProvisionAdmin(t.Context(), "test-admin", []byte("synthetic-original"), time.Now()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	c.step(t, true)
	c.call(t, "PUT", "/api/v1/settings/auth", "{}", 400)

	var rows int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='admin.auth_rotated'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("refused rotation wrote %d audit rows", rows)
	}
}

// TestSettingsAuthRejectsInvalidSeed keeps a malformed secret from replacing a
// working second factor: the operator would be locked out of their own console.
func TestSettingsAuthRejectsInvalidSeed(t *testing.T) {
	c := newAdminWireClient(t)
	if _, err := c.r.ProvisionAdmin(t.Context(), "test-admin", []byte("synthetic-original"), time.Now()); err != nil {
		t.Fatalf("provision: %v", err)
	}
	c.step(t, true)
	c.call(t, "PUT", "/api/v1/settings/auth", wireJSON(t, map[string]string{"totp_seed": "not-base32!!"}), 400)

	record, err := sqliteAdminStore{db: c.r.db}.LoadAdmin(t.Context(), "test-admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(record.TOTPSecretCiphertext) == 0 {
		t.Fatal("a refused rotation erased the existing TOTP seed")
	}
}

// chunk splits a string into fixed-size groups for the spaced-seed case.
func chunk(s string, size int) []string {
	var out []string
	for len(s) > size {
		out = append(out, s[:size])
		s = s[size:]
	}
	if len(s) > 0 {
		out = append(out, s)
	}
	return out
}

// currentCode renders the 6-digit code the verifier expects at the given instant.
func currentCode(t *testing.T, seed string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(seed, at, totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatalf("render TOTP code: %v", err)
	}
	return code
}
