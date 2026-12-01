// Environment isolation precautions: keep upstream PATs out of client config;
// scope temporary credentials to the loopback provider prefix, never write the
// caller's gitconfig, and always remove both temporary files at session close.
package gitexec

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Environment is the isolated environment for one Git subprocess lifetime.
type Environment struct {
	values         []string
	ConfigPath     string
	CredentialPath string
	localURL       string
	localCap       string
	once           sync.Once
	cleanupErr     error
}

// RewriteConfig contains no upstream credential; only local_cap is permitted.
type RewriteConfig struct {
	UpstreamURL string
	LocalURL    string
	LocalCap    string
}

// NewEnvironment creates isolated Git config and credential-store files. It
// never opens or alters the user's global gitconfig.
func NewEnvironment(config RewriteConfig) (*Environment, error) {
	upstream, err := parseOrigin(config.UpstreamURL)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	local, err := url.Parse(strings.TrimSpace(config.LocalURL))
	if err != nil || local == nil || local.Scheme != "http" || local.Host == "" || local.User != nil || local.RawQuery != "" || local.Fragment != "" {
		return nil, ErrInvalidConfig
	}
	if ip := net.ParseIP(local.Hostname()); ip == nil || !ip.IsLoopback() || local.Port() == "" || !strings.HasPrefix(local.Path, bridgePrefix) || !strings.HasSuffix(local.Path, "/") {
		return nil, ErrInvalidConfig
	}
	capability := strings.TrimSpace(config.LocalCap)
	if len(capability) < 16 || strings.ContainsAny(capability, "\r\n:@/\\\x00\"") {
		return nil, ErrInvalidConfig
	}
	upstreamPrefix := strings.TrimRight(upstream.String(), "/") + "/"
	localPrefix := strings.TrimRight(local.String(), "/") + "/"
	credentialURL := localPrefix
	// Git matches the URL-scoped helper before stripping the credential path.
	// Store only the loopback authority so one capability covers repositories
	// beneath this helper's provider prefix without matching other prefixes.

	credentialFile, err := os.CreateTemp("", "hufu-git-credential-")
	if err != nil {
		return nil, fmt.Errorf("gitexec: create temporary credential file: %w", err)
	}
	credentialPath := credentialFile.Name()
	cleanupCredential := func() {
		_ = credentialFile.Close()
		_ = os.Remove(credentialPath)
	}
	if err := credentialFile.Chmod(0o600); err != nil {
		cleanupCredential()
		return nil, fmt.Errorf("gitexec: protect temporary credential file: %w", err)
	}
	if _, err := fmt.Fprintf(credentialFile, "http://hufu:%s@%s\n", capability, local.Host); err != nil {
		cleanupCredential()
		return nil, fmt.Errorf("gitexec: write temporary credential file: %w", err)
	}
	if err := credentialFile.Close(); err != nil {
		cleanupCredential()
		return nil, fmt.Errorf("gitexec: close temporary credential file: %w", err)
	}

	helper := "store --file=" + fmt.Sprintf("%q", filepath.ToSlash(credentialPath))
	content := fmt.Sprintf(`[url %q]
	insteadOf = %q

[credential %q]
	helper = %q
	useHttpPath = false
`, localPrefix, upstreamPrefix, credentialURL, helper)
	configFile, err := os.CreateTemp("", "hufu-gitconfig-")
	if err != nil {
		_ = os.Remove(credentialPath)
		return nil, fmt.Errorf("gitexec: create temporary git config: %w", err)
	}
	configPath := configFile.Name()
	cleanupConfig := func() {
		_ = configFile.Close()
		_ = os.Remove(configPath)
	}
	if err := configFile.Chmod(0o600); err != nil {
		cleanupConfig()
		_ = os.Remove(credentialPath)
		return nil, fmt.Errorf("gitexec: protect temporary git config: %w", err)
	}
	if _, err := configFile.WriteString(content); err != nil {
		cleanupConfig()
		_ = os.Remove(credentialPath)
		return nil, fmt.Errorf("gitexec: write temporary git config: %w", err)
	}
	if err := configFile.Close(); err != nil {
		cleanupConfig()
		_ = os.Remove(credentialPath)
		return nil, fmt.Errorf("gitexec: close temporary git config: %w", err)
	}
	values := make([]string, 0, len(os.Environ())+2)
	for _, value := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(value), "GIT_CONFIG_") {
			continue
		}
		values = append(values, value)
	}
	values = append(values, "GIT_CONFIG_GLOBAL="+configPath, "GIT_CONFIG_NOSYSTEM=1")
	return &Environment{values: values, ConfigPath: configPath, CredentialPath: credentialPath, localURL: credentialURL, localCap: capability}, nil
}

// Env returns a copy suitable for exec.Cmd.Env.
func (e *Environment) Env() []string {
	if e == nil {
		return nil
	}
	return append([]string(nil), e.values...)
}

// LocalURL is the loopback URL used by Git after rewriting.
func (e *Environment) LocalURL() string {
	if e == nil {
		return ""
	}
	return e.localURL
}

// LocalCap returns the temporary capability associated with this environment.
func (e *Environment) LocalCap() string {
	if e == nil {
		return ""
	}
	return e.localCap
}

// Cleanup removes both temporary Git files exactly once.
func (e *Environment) Cleanup() error {
	if e == nil {
		return nil
	}
	e.once.Do(func() {
		for _, path := range []string{e.ConfigPath, e.CredentialPath} {
			if path == "" {
				continue
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && e.cleanupErr == nil {
				e.cleanupErr = err
			}
		}
	})
	return e.cleanupErr
}

// ConfigExists reports whether the config or credential file remains.
func (e *Environment) ConfigExists() bool {
	if e == nil {
		return false
	}
	for _, path := range []string{e.ConfigPath, e.CredentialPath} {
		if path != "" {
			if _, err := os.Stat(path); err == nil {
				return true
			}
		}
	}
	return false
}

// WorkingConfigPath returns the temporary configuration path.
func (e *Environment) WorkingConfigPath() string {
	if e == nil {
		return ""
	}
	return filepath.Clean(e.ConfigPath)
}
