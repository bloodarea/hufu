// Package secret implements authenticated per-record envelope encryption.
// 注意事项：密码学错误不得 panic 或包含密钥材料；轮换的事务生命周期由调用方控制。
package secret

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const (
	// NonceSize is the AES-GCM nonce size required by the storage contract.
	NonceSize = 12
	// CryptoVersionV1 identifies the current AES-256-GCM envelope format.
	CryptoVersionV1 uint32 = 1
)

var (
	ErrInvalidAAD        = errors.New("secret: invalid AAD")
	ErrInvalidEnvelope   = errors.New("secret: invalid envelope")
	ErrAuthentication    = errors.New("secret: authentication failed")
	ErrInvalidKeyVersion = errors.New("secret: invalid KEK version")
)

// TableName is a strongly typed persistent table identifier used by C5 AAD.
type TableName string

const (
	TableProviders         TableName = "providers"
	TableAdminAuth         TableName = "admin_auth"
	TableActiveCredentials TableName = "active_credentials"
)

// RecordID identifies one row whose secret is encrypted.
type RecordID string

// PrincipalID is a provider_id or device_id bound into AAD.
type PrincipalID string

// Purpose identifies the secret field/use bound into AAD.
type Purpose string

// AAD is an opaque, validated additional-authenticated-data value. Callers
// cannot construct a non-canonical value directly; use NewAAD.
type AAD struct {
	value     string
	table     TableName
	recordID  RecordID
	principal PrincipalID
	purpose   Purpose
	version   uint32
}

// NewAAD is the C5 constructor. It produces exactly
// hufu/v1|<table>|<record_id>|<provider_or_device_id>|<purpose>|kek_v<N>.
func NewAAD(table TableName, recordID RecordID, providerOrDeviceID PrincipalID, purpose Purpose, kekVersion uint32) (AAD, error) {
	if !validTable(table) || !validToken(string(recordID)) ||
		!validToken(string(providerOrDeviceID)) || !validToken(string(purpose)) || kekVersion == 0 {
		return AAD{}, ErrInvalidAAD
	}
	value := fmt.Sprintf("hufu/v1|%s|%s|%s|%s|kek_v%d", table, recordID, providerOrDeviceID, purpose, kekVersion)
	return AAD{value: value, table: table, recordID: recordID, principal: providerOrDeviceID, purpose: purpose, version: kekVersion}, nil
}

// String returns the canonical AAD representation for diagnostics/tests.
func (a AAD) String() string { return a.value }

// KEKVersion returns the version bound by this AAD.
func (a AAD) KEKVersion() uint32 { return a.version }

// Table returns the table this AAD is bound to. Rotation uses it to route a
// record back to the exact column set it came from.
func (a AAD) Table() TableName { return a.table }

// RecordID returns the row identifier bound by this AAD.
func (a AAD) RecordID() RecordID { return a.recordID }

// Principal returns the provider/device/admin identity bound by this AAD.
func (a AAD) Principal() PrincipalID { return a.principal }

// Purpose returns the field purpose bound by this AAD.
func (a AAD) Purpose() Purpose { return a.purpose }

// WithKEKVersion returns a new canonical AAD with the same row/purpose fields
// and a replacement positive KEK version. It is used by the re-encryption step
// of rotation so both GCM layers bind the currently stored kek_version.
func (a AAD) WithKEKVersion(version uint32) (AAD, error) {
	if a.value == "" {
		return AAD{}, ErrInvalidAAD
	}
	return NewAAD(a.table, a.recordID, a.principal, a.purpose, version)
}

func validTable(table TableName) bool {
	switch table {
	case TableProviders, TableAdminAuth, TableActiveCredentials:
		return true
	default:
		return false
	}
}

func validToken(value string) bool {
	if value == "" || strings.Contains(value, "|") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Envelope maps to the persistent dek_wrapped, dek_wrapped_nonce,
// secrets_ciphertext, secrets_nonce, kek_version, and crypto_version columns.
type Envelope struct {
	WrappedDEK      []byte `json:"dek_wrapped"`
	WrappedDEKNonce []byte `json:"dek_wrapped_nonce"`
	Ciphertext      []byte `json:"secrets_ciphertext"`
	Nonce           []byte `json:"secrets_nonce"`
	KEKVersion      uint32 `json:"kek_version"`
	CryptoVersion   uint32 `json:"crypto_version"`
}

// Encrypt creates a fresh random 256-bit DEK and independently generated
// 96-bit nonces, then encrypts the DEK and plaintext using AES-256-GCM. The
// returned buffers are caller-owned; plaintext is never logged or retained.
func Encrypt(ctx context.Context, keys KeyProvider, aad AAD, plaintext []byte) (Envelope, error) {
	if err := validateAAD(aad); err != nil {
		return Envelope{}, err
	}
	if keys == nil {
		return Envelope{}, ErrKeyUnavailable
	}
	kek, err := keys.Key(ctx, aad.version)
	if err != nil {
		return Envelope{}, err
	}
	defer wipe(kek)
	if len(kek) != KEKSize {
		return Envelope{}, ErrInvalidKEK
	}

	var dek [KEKSize]byte
	if _, err := io.ReadFull(rand.Reader, dek[:]); err != nil {
		return Envelope{}, fmt.Errorf("secret: generate DEK: %w", err)
	}
	defer wipe(dek[:])
	wrapNonce, dataNonce, err := randomNoncePair()
	if err != nil {
		return Envelope{}, err
	}
	wrapAEAD, err := newGCM(kek)
	if err != nil {
		return Envelope{}, err
	}
	dataAEAD, err := newGCM(dek[:])
	if err != nil {
		return Envelope{}, err
	}
	aadBytes := []byte(aad.value)
	return Envelope{
		WrappedDEK:      wrapAEAD.Seal(nil, wrapNonce, dek[:], aadBytes),
		WrappedDEKNonce: wrapNonce,
		Ciphertext:      dataAEAD.Seal(nil, dataNonce, plaintext, aadBytes),
		Nonce:           dataNonce,
		KEKVersion:      aad.version,
		CryptoVersion:   CryptoVersionV1,
	}, nil
}

// Decrypt authenticates the wrapped DEK and ciphertext against the exact AAD.
// Authentication failures return ErrAuthentication and never panic.
func Decrypt(ctx context.Context, keys KeyProvider, aad AAD, envelope Envelope) ([]byte, error) {
	if err := validateAAD(aad); err != nil {
		return nil, err
	}
	if keys == nil {
		return nil, ErrKeyUnavailable
	}
	if err := validateEnvelope(envelope, aad); err != nil {
		return nil, err
	}
	kek, err := keys.Key(ctx, envelope.KEKVersion)
	if err != nil {
		return nil, err
	}
	defer wipe(kek)
	if len(kek) != KEKSize {
		return nil, ErrInvalidKEK
	}
	dek, err := unwrapDEK(kek, aad, envelope)
	if err != nil {
		return nil, err
	}
	defer wipe(dek)
	dataAEAD, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	plaintext, err := dataAEAD.Open(nil, envelope.Nonce, envelope.Ciphertext, []byte(aad.value))
	if err != nil {
		return nil, fmt.Errorf("%w: record ciphertext rejected", ErrAuthentication)
	}
	return plaintext, nil
}

// RotateEnvelope decrypts and re-encrypts the data and wraps the same DEK with
// a newer KEK. Both GCM layers get fresh, distinct nonces and AAD bound to the
// new version. The caller must persist the result and commit its transaction
// before retiring the old KEK.
func RotateEnvelope(ctx context.Context, oldKeys, newKeys KeyProvider, envelope Envelope, oldAAD AAD, newVersion uint32) (Envelope, error) {
	if err := validateAAD(oldAAD); err != nil {
		return Envelope{}, err
	}
	if oldKeys == nil || newKeys == nil {
		return Envelope{}, ErrKeyUnavailable
	}
	if newVersion <= envelope.KEKVersion {
		return Envelope{}, ErrInvalidKeyVersion
	}
	if err := validateEnvelope(envelope, oldAAD); err != nil {
		return Envelope{}, err
	}
	oldKEK, err := oldKeys.Key(ctx, envelope.KEKVersion)
	if err != nil {
		return Envelope{}, err
	}
	defer wipe(oldKEK)
	newKEK, err := newKeys.Key(ctx, newVersion)
	if err != nil {
		return Envelope{}, err
	}
	defer wipe(newKEK)
	if len(oldKEK) != KEKSize || len(newKEK) != KEKSize {
		return Envelope{}, ErrInvalidKEK
	}
	dek, err := unwrapDEK(oldKEK, oldAAD, envelope)
	if err != nil {
		return Envelope{}, err
	}
	defer wipe(dek)
	oldDataAEAD, err := newGCM(dek)
	if err != nil {
		return Envelope{}, err
	}
	plaintext, err := oldDataAEAD.Open(nil, envelope.Nonce, envelope.Ciphertext, []byte(oldAAD.value))
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: record ciphertext rejected", ErrAuthentication)
	}
	defer wipe(plaintext)

	newAAD, err := oldAAD.WithKEKVersion(newVersion)
	if err != nil {
		return Envelope{}, err
	}
	wrapNonce, dataNonce, err := randomNoncePair()
	if err != nil {
		return Envelope{}, err
	}
	newWrapAEAD, err := newGCM(newKEK)
	if err != nil {
		return Envelope{}, err
	}
	newDataAEAD, err := newGCM(dek)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		WrappedDEK:      newWrapAEAD.Seal(nil, wrapNonce, dek, []byte(newAAD.value)),
		WrappedDEKNonce: wrapNonce,
		Ciphertext:      newDataAEAD.Seal(nil, dataNonce, plaintext, []byte(newAAD.value)),
		Nonce:           dataNonce,
		KEKVersion:      newVersion,
		CryptoVersion:   CryptoVersionV1,
	}, nil
}

// RotationRecord is an input/output pair for batch KEK rotation.
type RotationRecord struct {
	AAD      AAD
	Envelope Envelope
}

// RotationPersister writes one rotated record using caller-provided storage.
// Its closure is expected to run inside the caller's transaction.
type RotationPersister func(ctx context.Context, record RotationRecord) error

// RotateBatch re-wraps records in bounded batches and sends each rotated value
// to persist. No database or transaction is opened here: callers must invoke
// this function inside their transaction and roll back if it returns an error.
// Old KEKs must remain available until that transaction commits successfully.
func RotateBatch(ctx context.Context, records []RotationRecord, oldKeys, newKeys KeyProvider, newVersion uint32, batchSize int, persist RotationPersister) error {
	if batchSize < 1 || persist == nil || oldKeys == nil || newKeys == nil || newVersion == 0 {
		return fmt.Errorf("secret: invalid batch rotation arguments")
	}
	for start := 0; start < len(records); start += batchSize {
		end := start + batchSize
		if end > len(records) {
			end = len(records)
		}
		for _, record := range records[start:end] {
			rotated, err := RotateEnvelope(ctx, oldKeys, newKeys, record.Envelope, record.AAD, newVersion)
			if err != nil {
				return err
			}
			if err := persist(ctx, RotationRecord{AAD: mustWithVersion(record.AAD, newVersion), Envelope: rotated}); err != nil {
				return fmt.Errorf("secret: persist rotated record: %w", err)
			}
		}
	}
	return nil
}

func mustWithVersion(aad AAD, version uint32) AAD {
	updated, _ := aad.WithKEKVersion(version)
	return updated
}

func validateAAD(aad AAD) error {
	if aad.value == "" || aad.version == 0 {
		return ErrInvalidAAD
	}
	canonical, err := NewAAD(aad.table, aad.recordID, aad.principal, aad.purpose, aad.version)
	if err != nil || canonical.value != aad.value {
		return ErrInvalidAAD
	}
	return nil
}

func validateEnvelope(envelope Envelope, aad AAD) error {
	if envelope.CryptoVersion != CryptoVersionV1 || envelope.KEKVersion == 0 || envelope.KEKVersion != aad.version {
		return ErrInvalidEnvelope
	}
	if len(envelope.WrappedDEKNonce) != NonceSize || len(envelope.Nonce) != NonceSize {
		return ErrInvalidEnvelope
	}
	if len(envelope.WrappedDEK) < aes.BlockSize+KEKSize || len(envelope.Ciphertext) < aes.BlockSize {
		return ErrInvalidEnvelope
	}
	return nil
}

func unwrapDEK(kek []byte, aad AAD, envelope Envelope) ([]byte, error) {
	wrapAEAD, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	dek, err := wrapAEAD.Open(nil, envelope.WrappedDEKNonce, envelope.WrappedDEK, []byte(aad.value))
	if err != nil || len(dek) != KEKSize {
		wipe(dek)
		return nil, fmt.Errorf("%w: wrapped DEK rejected", ErrAuthentication)
	}
	return dek, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KEKSize {
		return nil, ErrInvalidKEK
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secret: create AES cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

func randomNoncePair() ([]byte, []byte, error) {
	wrapNonce := make([]byte, NonceSize)
	dataNonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, wrapNonce); err != nil {
		return nil, nil, fmt.Errorf("secret: generate wrapping nonce: %w", err)
	}
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := io.ReadFull(rand.Reader, dataNonce); err != nil {
			return nil, nil, fmt.Errorf("secret: generate data nonce: %w", err)
		}
		if !equalBytes(wrapNonce, dataNonce) {
			return wrapNonce, dataNonce, nil
		}
	}
	return nil, nil, fmt.Errorf("secret: could not generate distinct nonces")
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
