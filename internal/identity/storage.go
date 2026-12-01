// 注意事项：系统钥匙串失败必须停止自动存储并提示用户；不得写明文临时文件。
// 口令文件必须由用户显式选择并确认；后端错误不得把凭据内容带入日志或提示。
package identity

import (
	"encoding/base64"
	"errors"

	"github.com/zalando/go-keyring"
)

var (
	ErrSecureStoreUnavailable = errors.New("OS secure storage unavailable")
	ErrNotFound               = errors.New("device identity not found")
	ErrConfirmationRequired   = errors.New("explicit encrypted-file confirmation required")
)

// SecureStorageUnavailableMessage is safe to display verbatim. It deliberately
// does not interpolate a backend error, which could contain credential values.
const SecureStorageUnavailableMessage = "系统安全存储不可用（钥匙串服务未运行、已锁定或访问被拒绝）。已拒绝静默降级，不会写入明文私钥。请选择：1）显式确认使用口令加密文件（Argon2id + AES-256-GCM）；2）中止。"

// ConfirmationRequiredError tells a UI to obtain a choice, never to auto-retry
// with an implicit default. errors.Is also identifies secure-store unavailability.
type ConfirmationRequiredError struct{}

func (*ConfirmationRequiredError) Error() string { return SecureStorageUnavailableMessage }
func (*ConfirmationRequiredError) Is(target error) bool {
	return target == ErrConfirmationRequired || target == ErrSecureStoreUnavailable
}

// SecureStore owns protected storage of opaque records. Implementations must not
// log their input. Get returns caller-owned bytes so the caller can clear them.
type SecureStore interface {
	Set(account string, secret []byte) error
	Get(account string) ([]byte, error)
}

// KeyringStore delegates platform protection to go-keyring: Windows Credential
// Manager, macOS Keychain, or Linux Secret Service. It never uses a file fallback.
type KeyringStore struct {
	service string
	set     func(service, account, secret string) error
	get     func(service, account string) (string, error)
}

var _ SecureStore = (*KeyringStore)(nil)

// NewKeyringStore does not probe or mutate the OS keyring until Set/Get is used.
func NewKeyringStore(service string) *KeyringStore {
	return &KeyringStore{service: service, set: keyring.Set, get: keyring.Get}
}

func (s *KeyringStore) Set(account string, secret []byte) error {
	if s == nil || s.service == "" || account == "" || s.set == nil {
		return ErrSecureStoreUnavailable
	}
	if err := s.set(s.service, account, base64.StdEncoding.EncodeToString(secret)); err != nil {
		return ErrSecureStoreUnavailable
	}
	return nil
}

func (s *KeyringStore) Get(account string) ([]byte, error) {
	if s == nil || s.service == "" || account == "" || s.get == nil {
		return nil, ErrSecureStoreUnavailable
	}
	value, err := s.get(s.service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, ErrSecureStoreUnavailable
	}
	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, ErrInvalidIdentity
	}
	return data, nil
}

// EncryptedFileOptions is a UI decision, not an automatic fallback policy.
// Supplying Path/Passphrase alone is not consent: Confirmed must be true only
// after the user explicitly selects and confirms the encrypted-file option.
// The caller owns Passphrase and should clear it when no longer needed.
type EncryptedFileOptions struct {
	Confirmed  bool
	Path       string
	Passphrase []byte
}

type StorageBackend string

const (
	StorageKeyring       StorageBackend = "keyring"
	StorageEncryptedFile StorageBackend = "encrypted-file"
)

// SaveDevice always attempts OS secure storage first. On failure it performs no
// filesystem operation until explicit encrypted-file consent has been supplied.
// A failed secure-store write never selects an unencrypted file code path.
func SaveDevice(store SecureStore, account string, device *Device, fallback *EncryptedFileOptions) (StorageBackend, error) {
	if account == "" {
		return "", errors.New("device storage account is required")
	}
	record, err := marshalDevice(device)
	if err != nil {
		return "", err
	}
	defer clear(record)
	if store != nil {
		if err := store.Set(account, record); err == nil {
			return StorageKeyring, nil
		}
	}
	if fallback == nil || !fallback.Confirmed {
		return "", &ConfirmationRequiredError{}
	}
	if err := saveEncryptedRecord(fallback.Path, fallback.Passphrase, record); err != nil {
		return "", err
	}
	return StorageEncryptedFile, nil
}

// LoadDevice never generates a replacement identity or consults local files.
func LoadDevice(store SecureStore, account string) (*Device, error) {
	if store == nil {
		return nil, ErrSecureStoreUnavailable
	}
	record, err := store.Get(account)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		if errors.Is(err, ErrInvalidIdentity) {
			return nil, ErrInvalidIdentity
		}
		return nil, ErrSecureStoreUnavailable
	}
	defer clear(record)
	return unmarshalDevice(record)
}
