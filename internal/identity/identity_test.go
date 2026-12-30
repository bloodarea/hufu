// 注意事项：测试密钥和口令均在运行时随机生成；测试不得依赖真实桌面钥匙串。
// 负向用例必须扫描所有落盘字节，日志不得输出私钥、种子、DER 或测试口令。
package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

type fakeSecureStore struct {
	values  map[string][]byte
	failure error
	writes  int
}

func (f *fakeSecureStore) Set(account string, data []byte) error {
	f.writes++
	if f.failure != nil {
		return f.failure
	}
	if f.values == nil {
		f.values = make(map[string][]byte)
	}
	f.values[account] = bytes.Clone(data)
	return nil
}

func (f *fakeSecureStore) Get(account string) ([]byte, error) {
	if f.failure != nil {
		return nil, f.failure
	}
	data, found := f.values[account]
	if !found {
		return nil, ErrNotFound
	}
	return bytes.Clone(data), nil
}

func newTestDevice(t *testing.T) *Device {
	t.Helper()
	device, err := GenerateDevice(t.Name(), time.Hour)
	if err != nil {
		t.Fatal("generate device:", err)
	}
	return device
}

func randomPassphrase(t *testing.T) []byte {
	t.Helper()
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		t.Fatal("generate test passphrase:", err)
	}
	t.Cleanup(func() { clear(value) })
	return value
}

func assertSameDevice(t *testing.T, want, got *Device) {
	t.Helper()
	if !bytes.Equal(want.CertificateDER(), got.CertificateDER()) ||
		!bytes.Equal(want.privateKey, got.privateKey) {
		t.Fatal("persisted identity does not match original")
	}
	message := []byte("runtime device possession test")
	signature, err := got.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(want.Public().(ed25519.PublicKey), message, signature) {
		t.Fatal("restored identity cannot prove key possession")
	}
}

func assertNoPlaintextFiles(t *testing.T, root string, device *Device) int {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(device.privateKey)
	if err != nil {
		t.Fatal("marshal test private key:", err)
	}
	defer clear(der)
	seed := device.privateKey.Seed()
	defer clear(seed)
	needles := [][]byte{device.privateKey, seed, der}
	for _, material := range [][]byte{device.privateKey, seed, der} {
		needles = append(needles, []byte(base64.StdEncoding.EncodeToString(material)), []byte(hex.EncodeToString(material)))
	}
	needles = append(needles, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	files := 0
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("unexpected non-regular test file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		for _, needle := range needles {
			if bytes.Contains(data, needle) {
				t.Error("private key material found in a filesystem file")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal("scan all test directory file bytes:", err)
	}
	return files
}

// (a) All persistence is injected, so no OS keyring or desktop is required.
func TestKeyringAvailableRoundTrip(t *testing.T) {
	device := newTestDevice(t)
	store := &fakeSecureStore{}
	unusedPath := filepath.Join(t.TempDir(), "must-not-be-created.key")
	backend, err := SaveDevice(store, "device-1", device, &EncryptedFileOptions{
		Confirmed: true, Path: unusedPath, Passphrase: randomPassphrase(t),
	})
	if err != nil || backend != StorageKeyring || store.writes != 1 {
		t.Fatal("available keyring must be preferred:", err)
	}
	got, err := LoadDevice(store, "device-1")
	if err != nil {
		t.Fatal("load identity:", err)
	}
	assertSameDevice(t, device, got)
	if _, err := os.Stat(unusedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful keyring storage must not create fallback file")
	}
	t.Log("(a) fake secure-store save/load round trip succeeded; no file fallback")
}

// (b) Refusal includes a user-readable choice and checks raw seed, key, PKCS#8
// DER and common encodings across every file, including pre-existing files.
func TestSecureStoreUnavailableRejectsSilentPlaintextFallback(t *testing.T) {
	for _, scenario := range []string{"nil-store", "unavailable-no-choice", "file-selected-without-confirmation"} {
		t.Run(scenario, func(t *testing.T) {
			device := newTestDevice(t)
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "nested"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "nested", "existing.txt"), []byte("public directory sentinel"), 0600); err != nil {
				t.Fatal(err)
			}
			var store SecureStore = &fakeSecureStore{failure: errors.New("simulated missing D-Bus Secret Service")}
			if scenario == "nil-store" {
				store = nil
			}
			var fallback *EncryptedFileOptions
			path := filepath.Join(root, "device.key")
			if scenario == "file-selected-without-confirmation" {
				fallback = &EncryptedFileOptions{Path: path, Passphrase: randomPassphrase(t)}
			}
			backend, err := SaveDevice(store, "device-1", device, fallback)
			if !errors.Is(err, ErrConfirmationRequired) || !errors.Is(err, ErrSecureStoreUnavailable) || backend != "" {
				t.Fatal("must refuse silent plaintext fallback with explicit confirmation error")
			}
			if err.Error() != SecureStorageUnavailableMessage {
				t.Fatal("must show the complete safe user choice message")
			}
			for _, required := range []string{"系统安全存储不可用", "拒绝静默降级", "口令加密文件", "中止"} {
				if !strings.Contains(err.Error(), required) {
					t.Fatal("user message omits reason or explicit choice")
				}
			}
			if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("unconfirmed fallback created a file")
			}
			if files := assertNoPlaintextFiles(t, root, device); files != 1 {
				t.Fatal("unconfirmed save changed the directory's file inventory")
			}
			t.Log("拒绝静默降级：扫描目录内所有文件，私钥、种子、PKCS#8 DER 及其编码均未落盘")
			t.Log("用户提示：" + err.Error())
		})
	}
}

// (c) Explicit confirmation is the only route to an encrypted local file.
func TestConfirmedEncryptedFileRoundTrip(t *testing.T) {
	device := newTestDevice(t)
	root := t.TempDir()
	path := filepath.Join(root, "device.key")
	passphrase := randomPassphrase(t)
	store := &fakeSecureStore{failure: ErrSecureStoreUnavailable}
	backend, err := SaveDevice(store, "device-1", device, &EncryptedFileOptions{
		Confirmed: true, Path: path, Passphrase: passphrase,
	})
	if err != nil || backend != StorageEncryptedFile {
		t.Fatal("confirmed encrypted file save:", err)
	}
	got, err := LoadEncryptedFile(path, passphrase)
	if err != nil {
		t.Fatal("decrypt identity:", err)
	}
	assertSameDevice(t, device, got)
	assertEncryptedFilePermissions(t, path)
	if files := assertNoPlaintextFiles(t, root, device); files != 1 {
		t.Fatal("unexpected encrypted identity file inventory")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, []byte(encryptedFileMagic)) {
		t.Fatal("file is not the versioned encrypted format")
	}
	t.Log("(c) explicit confirmation -> Argon2id + AES-256-GCM round trip; no plaintext seed/private DER")
}

// (d) The fingerprint must hash certificate SPKI and use the frozen wire format.
func TestSPKIFingerprintFormat(t *testing.T) {
	device := newTestDevice(t)
	fingerprint, err := device.Fingerprint()
	if err != nil || !strings.HasPrefix(fingerprint, "sha256:") || len(strings.TrimPrefix(fingerprint, "sha256:")) != 64 {
		t.Fatal("fingerprint must have sha256: plus 64 hex characters")
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(fingerprint, "sha256:"))
	if err != nil || len(decoded) != sha256.Size {
		t.Fatal("invalid SHA-256 fingerprint hex")
	}
	cert, err := x509.ParseCertificate(device.CertificateDER())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if !bytes.Equal(decoded, sum[:]) {
		t.Fatal("fingerprint did not hash certificate SubjectPublicKeyInfo")
	}
	if !bytes.Equal(cert.PublicKey.(ed25519.PublicKey), device.Public().(ed25519.PublicKey)) ||
		cert.SignatureAlgorithm != x509.PureEd25519 || cert.IsCA ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		t.Fatal("certificate must be self-signed by device Ed25519 key")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		!cert.NotAfter.After(time.Now()) || !cert.NotBefore.Before(time.Now()) {
		t.Fatal("certificate must be valid and restricted to client authentication")
	}
	tlsCert, err := device.TLSCertificate()
	if err != nil || tlsCert.PrivateKey != device {
		t.Fatal("TLS must use the encapsulated device signer")
	}
	t.Log("(d) certificate SPKI SHA-256 equals fingerprint; sha256: prefix + 64 lowercase hex characters")
}

func TestKeyringAdapterUnavailableAndNotFound(t *testing.T) {
	store := NewKeyringStore("hufu-test")
	var saved string
	store.set = func(service, account, secret string) error {
		if service != "hufu-test" || account != "device-1" {
			t.Fatal("incorrect keyring namespace")
		}
		saved = secret
		return nil
	}
	store.get = func(_, _ string) (string, error) { return saved, nil }
	payload := make([]byte, 32)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	defer clear(payload)
	if err := store.Set("device-1", payload); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get("device-1")
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("keyring adapter encoding round trip failed")
	}
	store.get = func(_, _ string) (string, error) { return "", keyring.ErrNotFound }
	if _, err := store.Get("device-1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing identity must not mean unavailable backend")
	}
	// A backend may include sensitive inputs in its own error. Never display it.
	secretError := errors.New(base64.StdEncoding.EncodeToString(payload))
	store.get = func(_, _ string) (string, error) { return "", secretError }
	store.set = func(_, _, _ string) error { return secretError }
	if _, err := store.Get("device-1"); !errors.Is(err, ErrSecureStoreUnavailable) || strings.Contains(err.Error(), secretError.Error()) {
		t.Fatal("unavailable backend was not safely classified")
	}
	if err := store.Set("device-1", payload); !errors.Is(err, ErrSecureStoreUnavailable) || strings.Contains(err.Error(), secretError.Error()) {
		t.Fatal("write failure was not safely classified")
	}
	store.get = func(_, _ string) (string, error) { return "not valid base64!", nil }
	if _, err := store.Get("device-1"); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatal("corrupt secure-store entry must not be accepted")
	}
}

func TestEncryptedFileRejectsWrongPasswordAndTampering(t *testing.T) {
	device := newTestDevice(t)
	path := filepath.Join(t.TempDir(), "device.key")
	passphrase := randomPassphrase(t)
	options := &EncryptedFileOptions{Confirmed: true, Path: path, Passphrase: passphrase}
	if _, err := SaveDevice(nil, "device-1", device, options); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadEncryptedFile(path, randomPassphrase(t)); !errors.Is(err, ErrDecryptionFailed) || got != nil {
		t.Fatal("wrong password must fail without returning a device")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{len(encryptedFileMagic), headerSize - nonceSize, len(original) - 1} {
		modified := bytes.Clone(original)
		modified[offset] ^= 1
		if err := os.WriteFile(path, modified, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadEncryptedFile(path, passphrase); !errors.Is(err, ErrDecryptionFailed) || got != nil {
			t.Fatal("modified salt, nonce or ciphertext must fail authentication")
		}
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveDevice(nil, "device-1", device, options); err == nil {
		t.Fatal("must never overwrite an existing identity")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, original) {
		t.Fatal("refused overwrite changed existing identity")
	}
}

func TestConfirmationStillRequiresPassphrase(t *testing.T) {
	device := newTestDevice(t)
	root := t.TempDir()
	if _, err := SaveDevice(nil, "device-1", device, &EncryptedFileOptions{
		Confirmed: true, Path: filepath.Join(root, "device.key"),
	}); !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatal("confirmed fallback with empty password must be refused")
	}
	if files := assertNoPlaintextFiles(t, root, device); files != 0 {
		t.Fatal("invalid password must not create any files")
	}
}

func TestIdentityValidationAndDiagnosticRedaction(t *testing.T) {
	if _, err := GenerateDevice("", time.Hour); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatal("empty device name accepted")
	}
	if _, err := GenerateDevice("device", 0); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatal("nonpositive certificate validity accepted")
	}
	device := newTestDevice(t)
	formatted := fmt.Sprintf("%v %+v %#v %v %+v %#v", device, device, device, *device, *device, *device)
	if strings.Count(formatted, "private key redacted") != 6 {
		t.Fatal("ordinary diagnostic formatting exposes internal state")
	}
	if _, err := LoadDevice(&fakeSecureStore{}, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing identity must be reported")
	}
	if _, err := LoadDevice(nil, "device-1"); !errors.Is(err, ErrSecureStoreUnavailable) {
		t.Fatal("nil store must be unavailable")
	}
	if _, err := unmarshalDevice([]byte("invalid-record")); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatal("invalid identity record accepted")
	}
	other := newTestDevice(t)
	device.certificate = other.certificate
	record, err := marshalDevice(device)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(record)
	if got, err := unmarshalDevice(record); !errors.Is(err, ErrInvalidIdentity) || got != nil {
		t.Fatal("mismatched certificate and private key accepted")
	}
}
