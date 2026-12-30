// admin_secret.go holds the shared AES-256-GCM helpers for admin_auth seals.
//
// Both the TOTP seed and the recoverable password use the same construction:
// AES-256-GCM under the current KEK with a canonical C5 AAD. Keeping the seal and
// open helpers in one place is what guarantees the two purposes stay
// interchangeable only in the AAD, never in the ciphertext.
package runtime

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"github.com/bloodarea/hufu/internal/secret"
)

// sealAdminSealed encrypts plaintext under key with the supplied AAD string and
// returns the ciphertext plus a fresh 96-bit nonce.
func sealAdminSealed(key []byte, aad string, plaintext []byte) ([]byte, []byte, error) {
	aead, err := adminAEAD(key)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, errors.New("runtime: cannot generate admin seal nonce")
	}
	return aead.Seal(nil, nonce, plaintext, []byte(aad)), nonce, nil
}

// openAdminSealed decrypts an admin_auth envelope. A nonce of the wrong length or
// an authentication failure is reported as an error, never as empty plaintext.
func openAdminSealed(key []byte, aad string, ciphertext, nonce []byte) ([]byte, error) {
	if len(nonce) != secret.NonceSize || len(ciphertext) == 0 {
		return nil, errors.New("runtime: invalid admin envelope")
	}
	aead, err := adminAEAD(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return nil, errors.New("runtime: admin envelope authentication failed")
	}
	return plain, nil
}

func adminAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("runtime: invalid KEK length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("runtime: cannot initialize cipher")
	}
	return cipher.NewGCM(block)
}

// openAdminSealed is the record-scoped variant used by the password manager.
func (r *Runtime) openAdminSealed(username, purpose string, ciphertext, nonce []byte, kekVersion uint32) ([]byte, error) {
	key, err := r.keys.Key(context.Background(), kekVersion)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aad, err := secret.NewAAD(secret.TableAdminAuth, secret.RecordID(username), "admin", secret.Purpose(purpose), kekVersion)
	if err != nil {
		return nil, err
	}
	return openAdminSealed(key, aad.String(), ciphertext, nonce)
}
