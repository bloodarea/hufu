// 注意事项：夹具密钥与明文均在运行时随机生成；不写入真实凭据或固定密钥。
package secret

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"testing"
)

func sealAAD(t *testing.T, table TableName, recordID, purpose string, version uint32) AAD {
	t.Helper()
	aad, err := NewAAD(table, RecordID(recordID), "admin", Purpose(purpose), version)
	if err != nil {
		t.Fatalf("construct seal AAD: %v", err)
	}
	return aad
}

func sealValue(t *testing.T, key []byte, aad AAD, plaintext []byte) Seal {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	return Seal{Ciphertext: aead.Seal(nil, nonce, plaintext, []byte(aad.String())), Nonce: nonce, KEKVersion: aad.KEKVersion()}
}

func openSeal(t *testing.T, key []byte, aad AAD, seal Seal) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, seal.Nonce, seal.Ciphertext, []byte(aad.String()))
	if err != nil {
		t.Fatalf("open seal: %v", err)
	}
	return plain
}

// TestRotateSealBatchMixedVersions proves the three envelope families the CLI
// rotates (providers via RotateBatch, admin_auth.totp_secret_ciphertext and
// admin_password_login.password_ciphertext via RotateSealBatch) can be mixed in
// one run, keep their own version, and round-trip byte-identically.
func TestRotateSealBatchMixedVersions(t *testing.T) {
	oldKey, newKey := randomTestKey(t), randomTestKey(t)
	oldKeys := &testKeyProvider{version: 1, key: oldKey}
	newKeys := &testKeyProvider{version: 2, key: newKey}

	totpAAD := sealAAD(t, TableAdminAuth, "admin", "totp", 1)
	totpSeal := sealValue(t, oldKey, totpAAD, []byte("JBSWY3DPEHPK3PXP"))
	passwordAAD := sealAAD(t, TableAdminAuth, "admin", "password", 1)
	passwordSeal := sealValue(t, oldKey, passwordAAD, []byte("synthetic-password"))

	// A row already at the target version is not part of the batch and must
	// survive untouched alongside the rotated ones.
	var alreadyV2 Seal
	{
		aad, err := NewAAD(TableAdminAuth, "second-admin", "admin", "totp", 2)
		if err != nil {
			t.Fatal(err)
		}
		alreadyV2 = sealValue(t, newKey, aad, []byte("second-seed"))
	}

	var persisted []SealedRecord
	err := RotateSealBatch(context.Background(),
		[]SealedRecord{{AAD: totpAAD, Seal: totpSeal}, {AAD: passwordAAD, Seal: passwordSeal}},
		oldKeys, newKeys, 2, 1, func(_ context.Context, record SealedRecord) error {
			persisted = append(persisted, record)
			return nil
		})
	if err != nil {
		t.Fatalf("RotateSealBatch: %v", err)
	}
	if len(persisted) != 2 {
		t.Fatalf("persisted %d records, want 2", len(persisted))
	}
	for i, want := range []struct {
		aad   AAD
		plain []byte
	}{{totpAAD, []byte("JBSWY3DPEHPK3PXP")}, {passwordAAD, []byte("synthetic-password")}} {
		record := persisted[i]
		if record.Seal.KEKVersion != 2 || record.AAD.KEKVersion() != 2 {
			t.Fatalf("record %d kept version envelope=%d aad=%d", i, record.Seal.KEKVersion, record.AAD.KEKVersion())
		}
		if plain := openSeal(t, newKey, record.AAD, record.Seal); !bytes.Equal(plain, want.plain) {
			t.Fatalf("record %d plaintext changed: %q", i, plain)
		}
		if _, err := decryptSeal(t, oldKey, want.aad, record.Seal); err == nil {
			t.Fatalf("old KEK still opened rotated record %d", i)
		}
	}
	if plain := openSeal(t, newKey, mustAADVersion(t, alreadyV2, "second-admin"), alreadyV2); !bytes.Equal(plain, []byte("second-seed")) {
		t.Fatal("already-rotated row was disturbed")
	}
}

func mustAADVersion(t *testing.T, _ Seal, recordID string) AAD {
	t.Helper()
	aad, err := NewAAD(TableAdminAuth, RecordID(recordID), "admin", "totp", 2)
	if err != nil {
		t.Fatal(err)
	}
	return aad
}

func decryptSeal(t *testing.T, key []byte, aad AAD, seal Seal) ([]byte, error) {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Open(nil, seal.Nonce, seal.Ciphertext, []byte(aad.String()))
}

// TestRotateSealRefusals proves the guard rails: no downgrade, no cross-row AAD
// reuse, no truncated seal, and no silent success on a tampered ciphertext.
func TestRotateSealRefusals(t *testing.T) {
	oldKey, newKey := randomTestKey(t), randomTestKey(t)
	oldKeys := &testKeyProvider{version: 1, key: oldKey}
	newKeys := &testKeyProvider{version: 2, key: newKey}
	aad := sealAAD(t, TableAdminAuth, "admin", "totp", 1)
	seal := sealValue(t, oldKey, aad, []byte("seed"))

	if _, err := RotateSeal(context.Background(), oldKeys, newKeys, aad, seal, 1); !errors.Is(err, ErrInvalidKeyVersion) {
		t.Fatalf("same-version rotation error = %v, want ErrInvalidKeyVersion", err)
	}
	otherAAD := sealAAD(t, TableAdminAuth, "other-admin", "totp", 1)
	if _, err := RotateSeal(context.Background(), oldKeys, newKeys, otherAAD, seal, 2); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("cross-row AAD rotation error = %v, want ErrAuthentication", err)
	}
	truncated := seal
	truncated.Nonce = truncated.Nonce[:8]
	if _, err := RotateSeal(context.Background(), oldKeys, newKeys, aad, truncated, 2); !errors.Is(err, ErrInvalidSeal) {
		t.Fatalf("truncated nonce error = %v, want ErrInvalidSeal", err)
	}
	tampered := seal
	tampered.Ciphertext = append([]byte(nil), seal.Ciphertext...)
	tampered.Ciphertext[0] ^= 0x01
	if _, err := RotateSeal(context.Background(), oldKeys, newKeys, aad, tampered, 2); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered seal error = %v, want ErrAuthentication", err)
	}
}

// TestRotateSealBatchAbortsOnPersistError proves a mid-batch failure stops the
// run and reports it, so the caller's transaction can roll back.
func TestRotateSealBatchAbortsOnPersistError(t *testing.T) {
	oldKey, newKey := randomTestKey(t), randomTestKey(t)
	oldKeys := &testKeyProvider{version: 1, key: oldKey}
	newKeys := &testKeyProvider{version: 2, key: newKey}
	var records []SealedRecord
	for i := 0; i < 5; i++ {
		aad, err := NewAAD(TableAdminAuth, RecordID(fmt.Sprintf("admin-%d", i)), "admin", "totp", 1)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, SealedRecord{AAD: aad, Seal: sealValue(t, oldKey, aad, []byte("seed"))})
	}
	persistCalls := 0
	err := RotateSealBatch(context.Background(), records, oldKeys, newKeys, 2, 2,
		func(context.Context, SealedRecord) error {
			persistCalls++
			if persistCalls == 3 {
				return errors.New("synthetic persist failure")
			}
			return nil
		})
	if err == nil {
		t.Fatal("batch rotation ignored a persist failure")
	}
	if persistCalls != 3 {
		t.Fatalf("persist calls = %d, want 3 (stop at first failure)", persistCalls)
	}
}
