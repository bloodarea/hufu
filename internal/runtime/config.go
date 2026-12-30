// config.go resolves service settings, persistent data paths and approved KEK sources.
// HUFU_KEK is explicitly development/CI-only; never echo key values, passphrases or derived bytes.
package runtime

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/web"
)

const defaultKEKVersion uint32 = 1

// defaultTunnelAddr is deliberately unprivileged: binding :443 needs root on
// Linux and fails outright in an unprivileged container, so a fresh install
// would die before the operator ever sees the console. Deployments that need
// the conventional port pass --tunnel-listen explicitly.
const defaultTunnelAddr = ":9443"

// Config contains public settings and optional injectable dependencies for tests.
// IdentityPassphrase is used only when the operator explicitly selects an encrypted
// identity file; callers should clear it after Open returns.
type Config struct {
	DataDir            string
	DatabasePath       string
	AdminAddr          string
	TunnelAddr         string
	KEKVersion         uint32
	KeyProvider        secret.KeyProvider
	IdentityStore      identity.SecureStore
	IdentityFilePath   string
	IdentityPassphrase []byte
	Assets             fs.FS
	Logger             *log.Logger
	DrainTimeout       time.Duration
	CredentialWorker   BackgroundWorker
	// DesktopMode marks the native desktop host. Only this mode may create the
	// first administrator automatically and grant it a passwordless session; the
	// HTTPS --web listener must leave it false so a remote visitor never inherits
	// administrator authority.
	DesktopMode bool

	// VaultKV configures the optional KV v2 SecretStore backend. All three fields
	// must be present for vault_kv providers to be readable; an empty address keeps
	// every provider on the local envelope, and a vault_kv row without this
	// configuration fails closed instead of falling back to plaintext.
	VaultKVAddr  string
	VaultKVMount string
	VaultKVToken string
}

// LoadConfig reads the supported environment-based configuration. Secret values
// are never included in returned errors or diagnostics.
func LoadConfig() (Config, error) {
	version := defaultKEKVersion
	if raw := os.Getenv("HUFU_KEK_VERSION"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || parsed == 0 {
			return Config{}, errors.New("runtime: HUFU_KEK_VERSION must be a positive integer")
		}
		version = uint32(parsed)
	}

	dataDir := os.Getenv("HUFU_DATA_DIR")
	if dataDir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return Config{}, errors.New("runtime: cannot determine user config directory")
		}
		dataDir = filepath.Join(base, "hufu")
	}
	return Config{
		DataDir:            dataDir,
		DatabasePath:       os.Getenv("HUFU_DATABASE_PATH"),
		AdminAddr:          envOr("HUFU_ADMIN_ADDR", "127.0.0.1:8443"),
		TunnelAddr:         envOr("HUFU_TUNNEL_ADDR", defaultTunnelAddr),
		KEKVersion:         version,
		IdentityFilePath:   os.Getenv("HUFU_IDENTITY_FILE"),
		IdentityPassphrase: []byte(os.Getenv("HUFU_IDENTITY_PASSPHRASE")),
		Assets:             web.Assets,
		Logger:             log.Default(),
		DrainTimeout:       10 * time.Second,
		VaultKVAddr:        os.Getenv("HUFU_VAULT_KV_ADDR"),
		VaultKVMount:       envOr("HUFU_VAULT_KV_MOUNT", "secret"),
		VaultKVToken:       os.Getenv("HUFU_VAULT_KV_TOKEN"),
	}, nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func (c Config) normalized() (Config, error) {
	if c.DataDir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return Config{}, errors.New("runtime: cannot determine user config directory")
		}
		c.DataDir = filepath.Join(base, "hufu")
	}
	if c.DatabasePath == "" {
		c.DatabasePath = filepath.Join(c.DataDir, "hufu.db")
	}
	if c.AdminAddr == "" {
		c.AdminAddr = admin.DefaultListenAddr
	}
	if c.TunnelAddr == "" {
		c.TunnelAddr = defaultTunnelAddr
	}
	if c.KEKVersion == 0 {
		c.KEKVersion = defaultKEKVersion
	}
	if c.Assets == nil {
		c.Assets = web.Assets
	}
	if c.Logger == nil {
		c.Logger = log.Default()
	}
	if c.DrainTimeout <= 0 {
		c.DrainTimeout = 10 * time.Second
	}
	if _, _, err := net.SplitHostPort(c.AdminAddr); err != nil {
		return Config{}, errors.New("runtime: invalid Admin listen address")
	}
	if _, _, err := net.SplitHostPort(c.TunnelAddr); err != nil {
		return Config{}, errors.New("runtime: invalid tunnel listen address")
	}
	if c.IdentityFilePath != "" && len(c.IdentityPassphrase) == 0 {
		return Config{}, errors.New("runtime: encrypted identity file requires HUFU_IDENTITY_PASSPHRASE; no plaintext fallback is permitted")
	}
	return c, nil
}

func (c Config) keyProvider() (secret.KeyProvider, string, error) {
	if c.KeyProvider != nil {
		return c.KeyProvider, kekSourceConfiguredProvider, nil
	}
	if path := os.Getenv("HUFU_KEK_FILE"); path != "" {
		keys, err := secret.NewFileKeyProvider(path, c.KEKVersion)
		return keys, kekSourceExternalFile, err
	}
	if _, ok := os.LookupEnv("HUFU_KEK"); ok {
		keys, err := secret.NewEnvKeyProvider(c.KEKVersion, c.Logger)
		return keys, kekSourceEnvironment, err
	}
	// No explicit source: create and reuse an owner-only key file inside the
	// data directory. A deployment that cannot satisfy the file permission policy
	// fails closed; it never falls back to a derived or plaintext key.
	path := filepath.Join(c.DataDir, localKEKFileNameFor(c.KEKVersion))
	if _, err := ensureLocalKEKFile(path, c.KEKVersion); err != nil {
		return nil, "", err
	}
	keys, err := secret.NewFileKeyProvider(path, c.KEKVersion)
	if err != nil {
		return nil, "", err
	}
	c.Logger.Printf("hufud: KEK source=local-file version=%d (data directory is key material; back it up separately)", c.KEKVersion)
	return keys, kekSourceLocalFile, nil
}

func loadOrCreateSalt(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) != secret.DefaultArgon2SaltSize {
			clear(data)
			return nil, errors.New("runtime: invalid TTY KEK salt file")
		}
		return data, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("runtime: cannot read TTY KEK salt file")
	}
	data = make([]byte, secret.DefaultArgon2SaltSize)
	if _, err := rand.Read(data); err != nil {
		return nil, errors.New("runtime: cannot generate TTY KEK salt")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("runtime: cannot create TTY KEK salt file: %w", err)
	}
	if _, err = file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		clear(data)
		return nil, errors.New("runtime: cannot persist TTY KEK salt")
	}
	if err = file.Close(); err != nil {
		clear(data)
		return nil, errors.New("runtime: cannot close TTY KEK salt file")
	}
	return data, nil
}
