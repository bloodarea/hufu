// Package vaultkv implements the optional Vault / OpenBao KV v2 SecretStore
// backend for provider credentials.
//
// The design is explicit that this backend replaces ONLY the sensitive credential
// read/write, never the relational metadata: devices, ACLs, audits and credential
// lifecycle stay in SQLite. There is also no one-click switch - an admin migrates
// explicitly, verifies, and can roll back - so this package exposes primitives
// and never a silent fallback.
//
// 注意事项：遵循 AGENTS.md > .agents/skills/ > 文件头注释；不得静默退化安全存储；
// 明文与 token 不入日志；切后端必须显式迁移并可回滚。
package vaultkv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	ErrInvalidConfig = errors.New("vaultkv: invalid configuration")
	ErrWriteFailed   = errors.New("vaultkv: write failed")
	ErrReadFailed    = errors.New("vaultkv: read failed")
	ErrNotFound      = errors.New("vaultkv: secret not found")
	ErrDeleteFailed  = errors.New("vaultkv: delete failed")
)

// Config describes one KV v2 mount.
type Config struct {
	// BaseURL is the Vault address, for example https://vault.example.com:8200.
	BaseURL string
	// Mount is the KV v2 mount name, for example "secret".
	Mount string
	// Prefix is an optional path prefix under the mount, for example "hufu/providers".
	Prefix string
	// Namespace is the optional Vault Enterprise namespace.
	Namespace string
}

// Validate rejects configurations that cannot be addressed safely. KV v2 requires
// the data to live under /data/ below the mount, which this package enforces.
func (c Config) Validate() error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || strings.TrimSuffix(u.Path, "/") != "" {
		return ErrInvalidConfig
	}
	if !validSegment(c.Mount) {
		return ErrInvalidConfig
	}
	if c.Prefix != "" && !validSegment(c.Prefix) {
		return ErrInvalidConfig
	}
	if c.Namespace != "" && !validSegment(c.Namespace) {
		return ErrInvalidConfig
	}
	return nil
}

// Store reads and writes secrets through KV v2. The Vault token is supplied per
// call and is never retained, so a rotated token takes effect immediately.
type Store struct {
	config Config
	client *http.Client
	now    func() time.Time
}

// NewStore validates the configuration and copies the client with redirects
// disabled so a redirect cannot carry the token to another host.
func NewStore(config Config, client *http.Client) (*Store, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copied.Timeout == 0 || copied.Timeout > 30*time.Second {
		copied.Timeout = 30 * time.Second
	}
	return &Store{config: config, client: &copied, now: time.Now}, nil
}

// NewUnsafeStore builds a store without the https requirement. It exists only so
// tests can target a loopback stub; production code must use NewStore.
func NewUnsafeStore(config Config, client *http.Client) *Store {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copied.Timeout == 0 || copied.Timeout > 30*time.Second {
		copied.Timeout = 30 * time.Second
	}
	return &Store{config: config, client: &copied, now: time.Now}
}

// secretPath builds the KV v2 data path for one record key. The key is a caller
// supplied identifier (the provider id) and is validated, never interpolated raw.
func (s *Store) secretPath(key string) (string, error) {
	if !validSegment(key) {
		return "", ErrInvalidConfig
	}
	base := "/v1/" + s.config.Mount + "/data/"
	if s.config.Prefix != "" {
		base += s.config.Prefix + "/"
	}
	return base + key, nil
}

// Write stores the credential material at the record key. The value map is
// serialized as-is; callers must already have encrypted or otherwise protected it
// if they do not trust this backend.
func (s *Store) Write(ctx context.Context, vaultToken, key string, value map[string]string) error {
	return s.write(ctx, vaultToken, key, value, 0)
}

// WriteVersion replaces only a specific, existing KV v2 version. There is no
// unconditional retry: a conflicting administrator write wins.
func (s *Store) WriteVersion(ctx context.Context, vaultToken, key string, value map[string]string, version int64) error {
	if version <= 0 {
		return ErrInvalidConfig
	}
	return s.write(ctx, vaultToken, key, value, version)
}

func (s *Store) write(ctx context.Context, vaultToken, key string, value map[string]string, version int64) error {
	if vaultToken == "" {
		return ErrWriteFailed
	}
	path, err := s.secretPath(key)
	if err != nil {
		return err
	}
	wire := map[string]any{"data": value}
	if version > 0 {
		wire["options"] = map[string]int64{"cas": version}
	}
	body, err := json.Marshal(wire)
	defer clear(body)
	if err != nil {
		return ErrInvalidConfig
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(s.config.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return ErrInvalidConfig
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", vaultToken)
	if s.config.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.config.Namespace)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: transport", ErrWriteFailed)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: status %d", ErrWriteFailed, resp.StatusCode)
	}
	return nil
}

// Read returns the stored map for the record key. A 404 maps to ErrNotFound so a
// caller can distinguish "no secret" from "backend unreachable" instead of
// silently falling back to another store.
func (s *Store) Read(ctx context.Context, vaultToken, key string) (map[string]string, error) {
	value, _, err := s.ReadVersion(ctx, vaultToken, key)
	return value, err
}

// ReadVersion returns metadata.version from the same read as the credential.
func (s *Store) ReadVersion(ctx context.Context, vaultToken, key string) (map[string]string, int64, error) {
	if vaultToken == "" {
		return nil, 0, ErrReadFailed
	}
	path, err := s.secretPath(key)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(s.config.BaseURL, "/")+path, nil)
	if err != nil {
		return nil, 0, ErrInvalidConfig
	}
	req.Header.Set("X-Vault-Token", vaultToken)
	if s.config.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.config.Namespace)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: transport", ErrReadFailed)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, 0, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, 0, fmt.Errorf("%w: status %d", ErrReadFailed, resp.StatusCode)
	}
	var envelope struct {
		Data struct {
			Data     map[string]string `json:"data"`
			Metadata struct {
				Version int64 `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	limited := io.LimitReader(resp.Body, 256<<10)
	if err := json.NewDecoder(limited).Decode(&envelope); err != nil {
		return nil, 0, fmt.Errorf("%w: decode", ErrReadFailed)
	}
	return envelope.Data.Data, envelope.Data.Metadata.Version, nil
}

// Delete removes the secret's latest version and its metadata so a destroyed
// provider cannot leave credential material behind. KV v2 needs the metadata
// endpoint for a permanent removal.
func (s *Store) Delete(ctx context.Context, vaultToken, key string) error {
	if vaultToken == "" {
		return ErrDeleteFailed
	}
	path, err := s.secretPath(key)
	if err != nil {
		return err
	}
	// Delete metadata to drop every version, not just the latest.
	base := strings.TrimSuffix(s.config.BaseURL, "/")
	meta := strings.Replace(path, "/data/", "/metadata/", 1)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+meta, nil)
	if err != nil {
		return ErrInvalidConfig
	}
	req.Header.Set("X-Vault-Token", vaultToken)
	if s.config.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.config.Namespace)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: transport", ErrDeleteFailed)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusNotFound {
		// Already gone; the desired end state holds.
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: status %d", ErrDeleteFailed, resp.StatusCode)
	}
	return nil
}

func validSegment(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '/') {
			return false
		}
	}
	return !strings.Contains(value, "//") && !strings.HasPrefix(value, "/") && !strings.HasSuffix(value, "/")
}
