// Operator-facing configuration helpers for the offline `hufud db`/`hufud kek`
// commands. Adding a method here keeps config.go (a shared file) untouched.
// 注意事项：只做路径归一化；不读取、不打印任何密钥材料。
package runtime

import "github.com/bloodarea/hufu/internal/secret"

// NormalizedForOperators applies the same defaults the service uses and returns
// the resolved database path, so a CLI command and the daemon always agree on
// which file (and therefore which `.hufu.lock`) they are operating on.
func (c Config) NormalizedForOperators() (Config, error) {
	return c.normalized()
}

// KeyProviderForVersion exposes the version-pinned key source builder to the
// offline operator commands without widening Config's public surface further.
func (c Config) KeyProviderForVersion(version uint32) (secret.KeyProvider, error) {
	normalized, err := c.normalized()
	if err != nil {
		return nil, err
	}
	return normalized.keyProviderForVersion(version)
}
