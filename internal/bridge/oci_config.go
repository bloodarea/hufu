// OCI client wiring for the local bridge.
//
// A distribution client cannot be handed a credential through an environment
// variable the way npm and pip can: it reads a config file, and it authenticates
// by following a challenge rather than by sending a header a wrapper could
// inject. The bridge answers that challenge itself (see bridge/oci.go), so all
// the client needs is to be pointed at the bridge with the capability registered
// as its login for that address.
//
// The config written here contains the loopback address and the bridge
// capability. It contains no upstream credential: the server injects that, and
// the capability only authorizes the bridge to forward for this provider.
package bridge

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// OCIConfigEnv returns a copy of env whose DOCKER_CONFIG points at a private
// directory holding one config.json that names this bridge as a registry and
// registers the bridge capability as the credential for that address.
//
// The caller's global config is never read or modified: DOCKER_CONFIG replaces
// the default lookup path for the child only.
func (b *Bridge) OCIConfigEnv(env []string) []string {
	dir := b.ociConfigDir
	if dir == "" {
		return env
	}
	if b.CapabilitySegment() == "" {
		return env
	}
	out := make([]string, 0, len(env)+2)
	for _, entry := range env {
		key, _, found := strings.Cut(entry, "=")
		if found && (strings.EqualFold(key, "DOCKER_CONFIG") || strings.EqualFold(key, "HUFU_REGISTRY_URL")) {
			continue
		}
		out = append(out, entry)
	}
	return append(out,
		"DOCKER_CONFIG="+dir,
		"HUFU_REGISTRY_URL="+b.OCIRegistryURL(),
	)
}

func (b *Bridge) OCIRegistryURL() string {
	return b.RegistryURL()
}

// writeOCIConfig creates the private docker config for this bridge. The file is
// created with the platform's protected permissions because it holds the
// capability; the upstream credential is never written here.
func (b *Bridge) writeOCIConfig(tempDir string) error {
	dir, err := os.MkdirTemp(tempDir, "hufu-docker-*")
	if err != nil {
		return fmt.Errorf("bridge: create temporary docker config directory: %w", err)
	}
	token := strings.TrimPrefix(b.CapabilitySegment(), "/c/")
	if token == "" {
		_ = os.RemoveAll(dir)
		return ErrInvalidConfig
	}
	// A distribution client matches a registry by host[:port], so the config key
	// is the bare loopback address while the URL it is pointed at carries the
	// capability path segment.
	host := strings.TrimPrefix(b.baseURL, "http://")
	config := map[string]any{
		"auths": map[string]any{
			host: map[string]any{
				"auth": encodeBasic("hufu", token),
			},
		},
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("bridge: encode docker config: %w", err)
	}
	path := filepath.Join(dir, "config.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("bridge: create docker config: %w", err)
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		_ = os.RemoveAll(dir)
		return fmt.Errorf("bridge: write docker config: %w", err)
	}
	// Reuse the npmrc hardening so the same verified private-permission logic
	// applies to any file that carries a local capability.
	if err := secureNPMRC(file); err != nil {
		_ = file.Close()
		_ = os.RemoveAll(dir)
		return fmt.Errorf("bridge: secure docker config: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("bridge: close docker config: %w", err)
	}
	b.ociConfigDir = dir
	return nil
}

// OCIConfigDir is the directory holding this bridge's temporary docker config.
// A serve-style command reports it so an operator can export DOCKER_CONFIG; the
// directory is removed when the bridge closes.
func (b *Bridge) OCIConfigDir() string { return b.ociConfigDir }

// GenericEnv points a client at this bridge through one environment variable.
//
// Maven, NuGet, RubyGems, Composer and Hex have no per-tool config format this
// package can safely synthesize without knowing each tool's schema, and writing
// a guessed file would be worse than writing none. The variable names the
// address the operator must configure; the capability travels as a path segment
// so no credential file is involved.
func (b *Bridge) GenericEnv(env []string, key string, suffix string) []string {
	out := make([]string, 0, len(env)+2)
	for _, entry := range env {
		name, _, found := strings.Cut(entry, "=")
		if found && (strings.EqualFold(name, key) || strings.EqualFold(name, "HUFU_REGISTRY_URL")) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, key+"="+b.ClientURL(suffix), "HUFU_REGISTRY_URL="+b.ClientURL(suffix))
}

// encodeBasic builds the `auth` field a distribution client expects. It is the
// base64 of user:password, which is the client's own storage format rather than
// an HTTP header value.
func encodeBasic(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}
