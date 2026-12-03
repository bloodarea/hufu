// Directly KEK-sealed values (no per-record DEK layer).
//
// admin_auth.totp_secret_ciphertext and admin_password_login.password_ciphertext
// are sealed straight under the KEK with AES-256-GCM and a canonical AAD. They
// have no wrapped DEK, so secret.Envelope — which always carries one — cannot
// represent them. This file adds the matching rotation primitive so a KEK
// version migration can re-seal those rows without weakening their binding.
// 注意事项：明文只在函数内存在，返回前清零；不得把密钥材料带入错误或日志。
package secret

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Seal is a value sealed directly under a KEK version.
type Seal struct {
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
	KEKVersion uint32 `json:"kek_version"`
}

// SealedRecord is an input/output pair for batch re-sealing.
type SealedRecord struct {
	AAD  AAD
	Seal Seal
}

// SealedPersister writes one re-sealed value inside the caller's transaction.
type SealedPersister func(ctx context.Context, record SealedRecord) error

var ErrInvalidSeal = errors.New("secret: invalid direct seal")

// RotateSeal decrypts with the old KEK and re-seals the same plaintext under
// newVersion with a fresh nonce and AAD bound to the new version.
func RotateSeal(ctx context.Context, oldKeys, newKeys KeyProvider, oldAAD AAD, seal Seal, newVersion uint32) (Seal, error) {
	if err := validateAAD(oldAAD); err != nil {
		return Seal{}, err
	}
	if oldKeys == nil || newKeys == nil {
		return Seal{}, ErrKeyUnavailable
	}
	if newVersion <= seal.KEKVersion {
		return Seal{}, ErrInvalidKeyVersion
	}
	if len(seal.Nonce) != NonceSize || len(seal.Ciphertext) < aes.BlockSize || seal.KEKVersion != oldAAD.version {
		return Seal{}, ErrInvalidSeal
	}
	oldKEK, err := oldKeys.Key(ctx, seal.KEKVersion)
	if err != nil {
		return Seal{}, err
	}
	defer wipe(oldKEK)
	newKEK, err := newKeys.Key(ctx, newVersion)
	if err != nil {
		return Seal{}, err
	}
	defer wipe(newKEK)
	if len(oldKEK) != KEKSize || len(newKEK) != KEKSize {
		return Seal{}, ErrInvalidKEK
	}
	oldAEAD, err := newGCM(oldKEK)
	if err != nil {
		return Seal{}, err
	}
	plaintext, err := oldAEAD.Open(nil, seal.Nonce, seal.Ciphertext, []byte(oldAAD.value))
	if err != nil {
		return Seal{}, fmt.Errorf("%w: direct seal rejected", ErrAuthentication)
	}
	defer wipe(plaintext)

	newAAD, err := oldAAD.WithKEKVersion(newVersion)
	if err != nil {
		return Seal{}, err
	}
	newAEAD, err := newGCM(newKEK)
	if err != nil {
		return Seal{}, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Seal{}, fmt.Errorf("secret: generate seal nonce: %w", err)
	}
	return Seal{
		Ciphertext: newAEAD.Seal(nil, nonce, plaintext, []byte(newAAD.value)),
		Nonce:      nonce,
		KEKVersion: newVersion,
	}, nil
}

// RotateSealBatch re-seals records in bounded batches. Like RotateBatch it opens
// no transaction: callers must run it inside theirs so a failure rolls back.
func RotateSealBatch(ctx context.Context, records []SealedRecord, oldKeys, newKeys KeyProvider, newVersion uint32, batchSize int, persist SealedPersister) error {
	if batchSize < 1 || persist == nil || oldKeys == nil || newKeys == nil || newVersion == 0 {
		return fmt.Errorf("secret: invalid batch re-seal arguments")
	}
	for start := 0; start < len(records); start += batchSize {
		end := start + batchSize
		if end > len(records) {
			end = len(records)
		}
		for _, record := range records[start:end] {
			rotated, err := RotateSeal(ctx, oldKeys, newKeys, record.AAD, record.Seal, newVersion)
			if err != nil {
				return err
			}
			if err := persist(ctx, SealedRecord{AAD: mustWithVersion(record.AAD, newVersion), Seal: rotated}); err != nil {
				return fmt.Errorf("secret: persist re-sealed record: %w", err)
			}
		}
	}
	return nil
}

// sealAEAD is exposed for callers that must seal a brand-new value (tests use
// Encrypt; runtime's admin seal helpers keep their own GCM helpers).
var _ cipher.AEAD
