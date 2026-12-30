// Package secret tests validate envelope authentication and KEK source behavior.
// 注意事项：测试密钥与口令均运行时随机生成，不含真实凭据或固定密钥材料。
package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

type testKeyProvider struct {
	version uint32
	key     []byte
}

func (p *testKeyProvider) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if version != p.version {
		return nil, ErrUnsupportedKeyVersion
	}
	return append([]byte(nil), p.key...), nil
}

func randomTestKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, KEKSize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return key
}

func randomTestBytes(t *testing.T, size int) []byte {
	t.Helper()
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		t.Fatalf("generate test bytes: %v", err)
	}
	return value
}

func testAAD(t *testing.T, recordID, providerID string, version uint32) AAD {
	t.Helper()
	aad, err := NewAAD(TableProviders, RecordID(recordID), PrincipalID(providerID), Purpose("credential"), version)
	if err != nil {
		t.Fatalf("construct AAD: %v", err)
	}
	return aad
}

func TestNonceIndependenceAndSize(t *testing.T) {
	key := &testKeyProvider{version: 1, key: randomTestKey(t)}
	for sample := 0; sample < 1000; sample++ {
		aad := testAAD(t, fmt.Sprintf("record-%d", sample), "provider-a", 1)
		envelope, err := Encrypt(context.Background(), key, aad, []byte("payload"))
		if err != nil {
			t.Fatalf("encrypt sample %d: %v", sample, err)
		}
		if got := len(envelope.WrappedDEKNonce); got != NonceSize {
			t.Fatalf("sample %d wrapping nonce length = %d, want %d", sample, got, NonceSize)
		}
		if got := len(envelope.Nonce); got != NonceSize {
			t.Fatalf("sample %d data nonce length = %d, want %d", sample, got, NonceSize)
		}
		if bytes.Equal(envelope.WrappedDEKNonce, envelope.Nonce) {
			t.Fatalf("sample %d reused wrapping and data nonces", sample)
		}
	}
}

func TestCiphertextTamperingFailsAuthentication(t *testing.T) {
	keys := &testKeyProvider{version: 1, key: randomTestKey(t)}
	aad := testAAD(t, "record-a", "provider-a", 1)
	envelope, err := Encrypt(context.Background(), keys, aad, []byte("sensitive payload"))
	if err != nil {
		t.Fatal(err)
	}
	envelope.Ciphertext[len(envelope.Ciphertext)-1] ^= 0x01
	if _, err := Decrypt(context.Background(), keys, aad, envelope); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered ciphertext error = %v, want ErrAuthentication", err)
	}
}

func TestCrossRowAADReplacementFailsAuthentication(t *testing.T) {
	keys := &testKeyProvider{version: 1, key: randomTestKey(t)}
	originalAAD := testAAD(t, "record-a", "provider-a", 1)
	envelope, err := Encrypt(context.Background(), keys, originalAAD, []byte("row-bound secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		recordID   string
		providerID string
	}{
		{name: "provider_id", recordID: "record-a", providerID: "provider-b"},
		{name: "record_id", recordID: "record-b", providerID: "provider-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replacedAAD := testAAD(t, tc.recordID, tc.providerID, 1)
			if _, err := Decrypt(context.Background(), keys, replacedAAD, envelope); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("cross-row AAD error = %v, want ErrAuthentication", err)
			}
		})
	}
}

func TestKEKRotationRewrapsBatches(t *testing.T) {
	oldKey := randomTestKey(t)
	newKey := randomTestKey(t)
	oldKeys := &testKeyProvider{version: 1, key: oldKey}
	newKeys := &testKeyProvider{version: 2, key: newKey}
	oldOnlyForV2 := &testKeyProvider{version: 2, key: oldKey}
	const recordCount = 19
	original := make([]RotationRecord, 0, recordCount)
	plaintexts := make([][]byte, 0, recordCount)
	for i := 0; i < recordCount; i++ {
		plaintext := []byte(fmt.Sprintf("credential payload %d", i))
		aad := testAAD(t, fmt.Sprintf("record-%d", i), "provider-a", 1)
		envelope, err := Encrypt(context.Background(), oldKeys, aad, plaintext)
		if err != nil {
			t.Fatalf("encrypt record %d: %v", i, err)
		}
		original = append(original, RotationRecord{AAD: aad, Envelope: envelope})
		plaintexts = append(plaintexts, plaintext)
	}

	rotated := make([]RotationRecord, 0, recordCount)
	persistCount := 0
	err := RotateBatch(context.Background(), original, oldKeys, newKeys, 2, 4, func(_ context.Context, record RotationRecord) error {
		persistCount++
		rotated = append(rotated, record)
		return nil
	})
	if err != nil {
		t.Fatalf("rotate batch: %v", err)
	}
	if persistCount != recordCount {
		t.Fatalf("persisted %d records, want %d", persistCount, recordCount)
	}
	for i, record := range rotated {
		if record.Envelope.KEKVersion != 2 || record.AAD.KEKVersion() != 2 {
			t.Fatalf("record %d version not updated: envelope=%d aad=%d", i, record.Envelope.KEKVersion, record.AAD.KEKVersion())
		}
		if _, err := Decrypt(context.Background(), oldOnlyForV2, record.AAD, record.Envelope); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("old KEK decrypted rotated record %d: %v", i, err)
		}
		got, err := Decrypt(context.Background(), newKeys, record.AAD, record.Envelope)
		if err != nil {
			t.Fatalf("new KEK cannot decrypt record %d: %v", i, err)
		}
		if !bytes.Equal(got, plaintexts[i]) {
			t.Fatalf("record %d plaintext changed during rotation", i)
		}
		before, err := Decrypt(context.Background(), oldKeys, original[i].AAD, original[i].Envelope)
		if err != nil || !bytes.Equal(before, got) {
			t.Fatalf("record %d plaintext did not round-trip before and after rotation: %v", i, err)
		}
	}
}

func TestEnvironmentProviderWarnsWithoutLeakingKey(t *testing.T) {
	key := randomTestKey(t)
	encodedKey := base64.StdEncoding.EncodeToString(key)
	t.Setenv("HUFU_KEK", encodedKey)
	var output bytes.Buffer
	provider, err := NewEnvKeyProvider(7, log.New(&output, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "SECURITY WARNING") || !strings.Contains(output.String(), "development/CI") {
		t.Fatalf("environment source warning missing: %q", output.String())
	}
	if strings.Contains(output.String(), encodedKey) {
		t.Fatal("environment source warning leaked the KEK value")
	}
	got, err := provider.Key(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("decoded environment KEK differs from configured value")
	}
}

func TestKeyProviderFileAndTTYDerivation(t *testing.T) {
	key := randomTestKey(t)
	keyPath := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	fileProvider, err := NewFileKeyProvider(keyPath, 3)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := fileProvider.Key(context.Background(), 3)
	if err != nil || !bytes.Equal(loaded, key) {
		t.Fatalf("file key load failed: %v", err)
	}

	salt := randomTestBytes(t, DefaultArgon2SaltSize)
	password := randomTestBytes(t, 32)
	ttyProvider, err := NewTTYKeyProvider(4, salt)
	if err != nil {
		t.Fatal(err)
	}
	ttyProvider.time = 1
	ttyProvider.memory = 8 * 1024
	ttyProvider.threads = 1
	ttyProvider.read = func() ([]byte, error) { return append([]byte(nil), password...), nil }
	derived, err := ttyProvider.Key(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	want := argon2.IDKey(password, salt, 1, 8*1024, 1, KEKSize)
	if !bytes.Equal(derived, want) {
		t.Fatal("TTY provider derived an unexpected key")
	}
}

func TestAADCanonicalFormatAndValidation(t *testing.T) {
	aad, err := NewAAD(TableActiveCredentials, "record-123", "device-456", "provider_secret", 12)
	if err != nil {
		t.Fatal(err)
	}
	const want = "hufu/v1|active_credentials|record-123|device-456|provider_secret|kek_v12"
	if aad.String() != want {
		t.Fatalf("AAD = %q, want %q", aad.String(), want)
	}
	if _, err := NewAAD(TableProviders, "bad|record", "provider-a", "credential", 1); !errors.Is(err, ErrInvalidAAD) {
		t.Fatalf("delimiter injection error = %v, want ErrInvalidAAD", err)
	}
	if _, err := NewAAD(TableName("unknown_table"), "record-a", "provider-a", "credential", 1); !errors.Is(err, ErrInvalidAAD) {
		t.Fatalf("unknown table error = %v, want ErrInvalidAAD", err)
	}
}
