// Package secret implements server-side KEK source adapters.
// 注意事项：只返回服务端使用的密钥材料；绝不记录口令、KEK 或派生结果。
package secret

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

const (
	// KEKSize is the required size of AES-256 keys.
	KEKSize = 32
	// DefaultArgon2Time is the default number of Argon2id iterations.
	DefaultArgon2Time uint32 = 3
	// DefaultArgon2MemoryKiB is Argon2id memory cost in KiB.
	DefaultArgon2MemoryKiB uint32 = 64 * 1024
	// DefaultArgon2Threads is the default Argon2id parallelism.
	DefaultArgon2Threads uint8 = 4
	// DefaultArgon2SaltSize is the minimum generated/persisted TTY salt size.
	DefaultArgon2SaltSize = 16
)

var (
	ErrUnsupportedKeyVersion = errors.New("secret: unsupported KEK version")
	ErrInvalidKEK            = errors.New("secret: KEK must be exactly 32 bytes")
	ErrKeyUnavailable        = errors.New("secret: KEK source is unavailable")
)

// KeyProvider is the C6 contract: Key returns a caller-owned server-side
// 256-bit KEK for the requested version or an error. Callers must not log key
// material and should wipe returned bytes as soon as the cryptographic operation ends.
type KeyProvider interface {
	Key(ctx context.Context, version uint32) ([]byte, error)
}

// FileKeyProvider reads one raw 32-byte key from a caller-managed secret file.
// The file must be protected by the operating system's secret-file ACL.
type FileKeyProvider struct {
	path    string
	version uint32
}

// NewFileKeyProvider configures a raw-key file for one KEK version.
func NewFileKeyProvider(path string, version uint32) (*FileKeyProvider, error) {
	if path == "" || version == 0 {
		return nil, fmt.Errorf("secret: file path and positive KEK version are required")
	}
	return &FileKeyProvider{path: path, version: version}, nil
}

// Key reads the configured file and rejects anything other than a raw AES-256 key.
func (p *FileKeyProvider) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if version != p.version {
		return nil, ErrUnsupportedKeyVersion
	}
	key, err := os.ReadFile(p.path)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read file secret", ErrKeyUnavailable)
	}
	if len(key) != KEKSize {
		wipe(key)
		return nil, ErrInvalidKEK
	}
	return key, nil
}

// TTYKeyProvider derives a KEK from a startup TTY passphrase with Argon2id.
// Salt and KDF parameters must be persisted by the caller alongside metadata;
// the passphrase and derived key are never persisted by this provider.
type TTYKeyProvider struct {
	version uint32
	salt    []byte
	read    func() ([]byte, error)
	time    uint32
	memory  uint32
	threads uint8
}

// NewTTYKeyProvider configures Argon2id with a caller-persisted salt of at least
// 16 bytes. The default KDF cost is 3 iterations, 64 MiB, and 4 lanes.
func NewTTYKeyProvider(version uint32, salt []byte) (*TTYKeyProvider, error) {
	if version == 0 || len(salt) < DefaultArgon2SaltSize {
		return nil, fmt.Errorf("secret: positive version and Argon2id salt of at least 16 bytes are required")
	}
	provider := &TTYKeyProvider{
		version: version,
		salt:    append([]byte(nil), salt...),
		time:    DefaultArgon2Time,
		memory:  DefaultArgon2MemoryKiB,
		threads: DefaultArgon2Threads,
	}
	provider.read = provider.readTTYPassword
	return provider, nil
}

// Key prompts on the controlling terminal and derives an AES-256 KEK using Argon2id.
func (p *TTYKeyProvider) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if version != p.version {
		return nil, ErrUnsupportedKeyVersion
	}
	password, err := p.read()
	if err != nil {
		return nil, fmt.Errorf("%w: TTY passphrase unavailable", ErrKeyUnavailable)
	}
	defer wipe(password)
	if len(password) == 0 {
		return nil, ErrKeyUnavailable
	}
	return argon2.IDKey(password, p.salt, p.time, p.memory, p.threads, KEKSize), nil
}

func (p *TTYKeyProvider) readTTYPassword() ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("stdin is not a TTY")
	}
	_, _ = fmt.Fprint(os.Stderr, "Enter Hufu KEK passphrase: ")
	password, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(os.Stderr)
	return password, err
}

// EnvKeyProvider reads a base64-encoded 32-byte HUFU_KEK value. It is intended
// only for development and CI and warns as soon as this source is enabled.
type EnvKeyProvider struct {
	version uint32
	getenv  func(string) (string, bool)
}

const envKEKWarning = "SECURITY WARNING: HUFU_KEK environment-variable KEK source is enabled; use only for development/CI."

// NewEnvKeyProvider enables the development/CI environment source and emits a
// fixed security warning to logger (or the standard logger). The key is never logged.
func NewEnvKeyProvider(version uint32, logger *log.Logger) (*EnvKeyProvider, error) {
	if version == 0 {
		return nil, fmt.Errorf("secret: positive KEK version is required")
	}
	if _, ok := os.LookupEnv("HUFU_KEK"); !ok {
		return nil, fmt.Errorf("%w: HUFU_KEK is not set", ErrKeyUnavailable)
	}
	if logger == nil {
		logger = log.Default()
	}
	logger.Print(envKEKWarning)
	return &EnvKeyProvider{version: version, getenv: os.LookupEnv}, nil
}

// Key decodes the environment value only when requested and never echoes it.
func (p *EnvKeyProvider) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if version != p.version {
		return nil, ErrUnsupportedKeyVersion
	}
	encoded, ok := p.getenv("HUFU_KEK")
	if !ok {
		return nil, ErrKeyUnavailable
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil || len(key) != KEKSize {
		wipe(key)
		return nil, ErrInvalidKEK
	}
	return key, nil
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("secret: context must not be nil")
	}
	return ctx.Err()
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
