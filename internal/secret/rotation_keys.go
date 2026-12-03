// Key providers that serve more than one KEK version at a time.
//
// A KEK version migration must simultaneously decrypt rows sealed under the old
// version and encrypt them under the new one. A single FileKeyProvider answers
// exactly one version, so rotation composes several sources here instead of
// guessing which key an operator meant.
// 注意事项：只做版本路由；不落盘、不打印、不缓存密钥材料的副本。
package secret

import (
	"context"
	"fmt"
	"sync"
)

// VersionedKeys routes a version request to the provider registered for it.
// Lookups never fall back to "the closest version": an unregistered version is
// an error, because using the wrong key would silently corrupt an envelope.
type VersionedKeys struct {
	mu        sync.RWMutex
	providers map[uint32]KeyProvider
}

// NewVersionedKeys returns an empty routing table.
func NewVersionedKeys() *VersionedKeys {
	return &VersionedKeys{providers: make(map[uint32]KeyProvider)}
}

// Register binds one version to one provider. Re-registering the same version
// is refused so a caller cannot accidentally shadow the old key mid-rotation.
func (v *VersionedKeys) Register(version uint32, provider KeyProvider) error {
	if v == nil {
		return ErrKeyUnavailable
	}
	if version == 0 || provider == nil {
		return fmt.Errorf("secret: version routing requires a positive version and a provider")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.providers == nil {
		v.providers = make(map[uint32]KeyProvider)
	}
	if _, exists := v.providers[version]; exists {
		return fmt.Errorf("secret: KEK version %d is already registered", version)
	}
	v.providers[version] = provider
	return nil
}

// Versions lists the registered versions in ascending order.
func (v *VersionedKeys) Versions() []uint32 {
	if v == nil {
		return nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	versions := make([]uint32, 0, len(v.providers))
	for version := range v.providers {
		versions = append(versions, version)
	}
	for i := 1; i < len(versions); i++ {
		for j := i; j > 0 && versions[j] < versions[j-1]; j-- {
			versions[j], versions[j-1] = versions[j-1], versions[j]
		}
	}
	return versions
}

// Key returns the caller-owned key material for version.
func (v *VersionedKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if v == nil {
		return nil, ErrKeyUnavailable
	}
	v.mu.RLock()
	provider := v.providers[version]
	v.mu.RUnlock()
	if provider == nil {
		return nil, fmt.Errorf("%w: version %d", ErrUnsupportedKeyVersion, version)
	}
	return provider.Key(ctx, version)
}

// ReadKeyFile loads exactly one raw 32-byte key from path for version. It is the
// operator-facing validator for `--new-key-file` and `--old-key-file`: a wrong
// size or a directory is rejected before any transaction opens.
func ReadKeyFile(path string, version uint32) ([]byte, error) {
	provider, err := NewFileKeyProvider(path, version)
	if err != nil {
		return nil, err
	}
	key, err := provider.Key(context.Background(), version)
	if err != nil {
		return nil, err
	}
	if len(key) != KEKSize {
		wipe(key)
		return nil, ErrInvalidKEK
	}
	return key, nil
}

// SameKeyMaterial reports whether two key buffers are byte-identical. Rotation
// uses it to refuse a "new" KEK that is actually the old one, which would bump
// the version without changing the key.
func SameKeyMaterial(a, b []byte) bool { return equalBytes(a, b) }
