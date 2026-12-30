// Admin provider configuration accepts only type-specific, non-secret fields.
// Repository IDs and their GitHub API namespace stay bound for the life of a provider.
package runtime

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/provider/githubapp"
	"github.com/bloodarea/hufu/internal/provider/oauth2git"
	"github.com/bloodarea/hufu/internal/provider/vaultdyn"
	"github.com/bloodarea/hufu/internal/resource"
)

type adminProviderConfig struct {
	Username       string           `json:"username,omitempty"`
	APIBaseURL     string           `json:"api_base_url,omitempty"`
	AppID          string           `json:"app_id,omitempty"`
	InstallationID int64            `json:"installation_id,omitempty"`
	Repositories   map[string]int64 `json:"repositories,omitempty"`
	// Driver selects the registry ecosystem. Exposed so an operator can create a
	// PyPI, Cargo or OCI provider through the console; npm stays the default.
	Driver         string `json:"driver,omitempty"`
	OCIAnonymous   bool   `json:"oci_anonymous,omitempty"`
	modelAnonymous bool
}

func publicProviderConfig(kind, base, raw string) adminProviderConfig {
	var stored providerRuntimeConfig
	var public adminProviderConfig
	if json.Unmarshal([]byte(raw), &stored) != nil {
		return public
	}
	switch kind {
	case "registry":
		// Only a known driver is echoed back; an unknown value is not a config.
		if validRegistryDriver(stored.Driver) {
			public.Driver = stored.Driver
			public.OCIAnonymous = stored.Driver == "oci" && stored.OCIAnonymous
			public.modelAnonymous = resource.IsModelDriver(stored.Driver) && stored.ModelAnonymous
		}
	case "genericgit":
		if validGitUsername(stored.Username) {
			public.Username = stored.Username
		}
	case "githubapp":
		if endpoint, ok := adminGitHubAPIBase(stored.APIBaseURL, base); ok {
			public.APIBaseURL = endpoint
		}
		if validGitHubAppID(stored.AppID) {
			public.AppID = stored.AppID
		}
		if stored.InstallationID > 0 {
			public.InstallationID = stored.InstallationID
		}
		public.Repositories = make(map[string]int64, len(stored.Repositories))
		for name, id := range stored.Repositories {
			if id > 0 && validGitHubRepository(name) {
				public.Repositories[name] = id
			}
		}
	}
	return public
}

// validRegistryDriver admits only the drivers this runtime actually implements.
// An unknown driver is rejected rather than silently treated as npm.
func validRegistryDriver(driver string) bool {
	if resource.IsModelDriver(driver) {
		return true
	}
	switch driver {
	case "", "npm", "pypi", "cargo", "oci", "maven", "nuget", "gems", "composer", "hex":
		return true
	}
	return false
}

// validTokenHost admits an operator-approved token service authority. It must be
// a bare host or host:port with no wildcard, path, or userinfo: the value is
// compared for exact equality, so anything looser would admit a lookalike or a
// host the operator did not intend.
func validTokenHost(host string) bool {
	if host == "" || len(host) > 255 || strings.ContainsAny(host, "*@/\\?#\"'\x00 \t\r\n") {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	parsed, err := url.Parse("https://" + host)
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	// A URL parse that produced extra structure means the input carried more
	// than an authority.
	if parsed.Host != host || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return false
	}
	for _, ch := range parsed.Hostname() {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9',
			ch == '-', ch == '.', ch == '_', ch == ':':
		default:
			return false
		}
	}
	return true
}

// oauth2Config projects stored metadata into the provider package's config. The
// client secret is deliberately absent: it is the provider credential and is
// passed separately, so it never lives in the non-secret config blob.
func oauth2Config(cfg providerRuntimeConfig) oauth2git.Config {
	if oauth2git.IsBitbucketCloud(cfg.TokenURL) {
		cfg.AuthScheme = "Basic"
		cfg.Username = "x-token-auth"
	}
	return oauth2git.Config{
		TokenURL:   cfg.TokenURL,
		ClientID:   cfg.ClientID,
		Scopes:     cfg.Scopes,
		AuthScheme: cfg.AuthScheme,
		Username:   cfg.Username,
	}
}

// vaultdynConfig projects stored metadata into the dynamic engine config.
func vaultdynConfig(cfg providerRuntimeConfig, base string) vaultdyn.Config {
	return vaultdyn.Config{
		BaseURL:     base,
		Mount:       cfg.Mount,
		Role:        cfg.Role,
		Engine:      cfg.Engine,
		Namespace:   cfg.Namespace,
		MaxTTLSec:   cfg.MaxTTLSec,
		SSHTargetIP: cfg.SSHTargetIP,
	}
}

func parseAdminProviderConfig(kind, base string, raw json.RawMessage) (cfg providerRuntimeConfig, ok bool) {
	fields := providerConfigObject(raw)
	if fields == nil {
		return cfg, false
	}
	switch kind {
	case "registry":
		// npm is the default driver and carries no per-kind config. Any other
		// registry driver must be named explicitly so its path grammar and verbs
		// are chosen by server metadata, never guessed from the URL.
		if len(fields) == 0 {
			return cfg, true
		}
		for key := range fields {
			switch key {
			case "driver", "token_hosts", "username":
			default:
				return cfg, false
			}
		}
		if json.Unmarshal(fields["driver"], &cfg.Driver) != nil || !validRegistryDriver(cfg.Driver) {
			return cfg, false
		}
		if raw, exists := fields["username"]; exists {
			if cfg.Driver != "oci" || json.Unmarshal(raw, &cfg.Username) != nil || !validGitUsername(cfg.Username) {
				return cfg, false
			}
		}
		if resource.IsModelDriver(cfg.Driver) && base != modelOrigin(cfg.Driver) {
			return cfg, false
		}
		// token_hosts is only meaningful for the oci driver, because only that
		// driver exchanges a credential at a registry-named endpoint.
		if raw, exists := fields["token_hosts"]; exists {
			if cfg.Driver != "oci" || json.Unmarshal(raw, &cfg.TokenHosts) != nil {
				return cfg, false
			}
			for _, host := range cfg.TokenHosts {
				if !validTokenHost(host) {
					return cfg, false
				}
			}
		}
		return cfg, cfg.Driver != ""
	case "oauth2git":
		// An OAuth2 Git provider is a proxy driver against a platform token
		// endpoint. token_url and client_id are required so a refresh can be
		// performed; the client secret travels as the provider credential.
		for key := range fields {
			switch key {
			case "token_url", "client_id", "scopes", "auth_scheme", "username":
			default:
				return cfg, false
			}
		}
		if json.Unmarshal(fields["token_url"], &cfg.TokenURL) != nil || cfg.TokenURL == "" {
			return cfg, false
		}
		if json.Unmarshal(fields["client_id"], &cfg.ClientID) != nil || cfg.ClientID == "" {
			return cfg, false
		}
		if raw, exists := fields["scopes"]; exists && json.Unmarshal(raw, &cfg.Scopes) != nil {
			return cfg, false
		}
		if raw, exists := fields["auth_scheme"]; exists && json.Unmarshal(raw, &cfg.AuthScheme) != nil {
			return cfg, false
		}
		if raw, exists := fields["username"]; exists && json.Unmarshal(raw, &cfg.Username) != nil {
			return cfg, false
		}
		return cfg, oauth2Config(cfg).Validate() == nil
	case "vaultdyn":
		// A dynamic engine provider needs the mount, role and engine so the
		// runtime knows which Vault path issues and which revoke applies.
		for key := range fields {
			switch key {
			case "mount", "role", "engine", "namespace", "max_ttl_sec", "ssh_target_ip":
			default:
				return cfg, false
			}
		}
		if json.Unmarshal(fields["mount"], &cfg.Mount) != nil || cfg.Mount == "" ||
			json.Unmarshal(fields["role"], &cfg.Role) != nil || cfg.Role == "" ||
			json.Unmarshal(fields["engine"], &cfg.Engine) != nil || cfg.Engine == "" {
			return cfg, false
		}
		if raw, exists := fields["namespace"]; exists && json.Unmarshal(raw, &cfg.Namespace) != nil {
			return cfg, false
		}
		if raw, exists := fields["max_ttl_sec"]; exists && json.Unmarshal(raw, &cfg.MaxTTLSec) != nil {
			return cfg, false
		}
		if raw, exists := fields["ssh_target_ip"]; exists && json.Unmarshal(raw, &cfg.SSHTargetIP) != nil {
			return cfg, false
		}
		return cfg, vaultdynConfig(cfg, base).Validate() == nil
	case "genericgit":
		if len(fields) == 0 {
			return cfg, true
		}
		ok := len(fields) == 1 && json.Unmarshal(fields["username"], &cfg.Username) == nil
		return cfg, ok && (cfg.Username == "" || validGitUsername(cfg.Username))
	case "githubapp":
		for key := range fields {
			switch key {
			case "app_id", "installation_id", "repositories", "api_base_url":
			default:
				return cfg, false
			}
		}
		if json.Unmarshal(fields["app_id"], &cfg.AppID) != nil || !validGitHubAppID(cfg.AppID) ||
			json.Unmarshal(fields["installation_id"], &cfg.InstallationID) != nil || cfg.InstallationID <= 0 {
			return cfg, false
		}
		if endpoint, exists := fields["api_base_url"]; exists && json.Unmarshal(endpoint, &cfg.APIBaseURL) != nil {
			return cfg, false
		}
		cfg.APIBaseURL, ok = adminGitHubAPIBase(cfg.APIBaseURL, base)
		if !ok {
			return cfg, false
		}
		if repositories, present := fields["repositories"]; present {
			cfg.Repositories, ok = parseAdminRepositories(repositories)
			return cfg, ok
		}
		// An App installation is one shared credential; registering repositories
		// can be a separate administrative step. No map means no token issuance.
		return cfg, true
	default:
		return cfg, false
	}
}

// Read each object key before decoding its value so duplicate mappings cannot
// be silently overwritten by encoding/json's normal last-value-wins behavior.
func providerConfigObject(raw json.RawMessage) map[string]json.RawMessage {
	if !json.Valid(raw) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if start, _ := decoder.Token(); start != json.Delim('{') {
		return nil
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		key, _ := decoder.Token()
		name := key.(string) // json.Valid and the opening delimiter ensure an object key.
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(value, []byte("null")) || fields[name] != nil {
			return nil
		}
		fields[name] = value
	}
	return fields
}

func parseAdminRepositories(raw json.RawMessage) (map[string]int64, bool) {
	fields := providerConfigObject(raw)
	if fields == nil {
		return nil, false
	}
	repositories := make(map[string]int64, len(fields))
	ids := make(map[int64]bool, len(fields))
	names := make(map[string]bool, len(fields))
	for name, rawID := range fields {
		var id int64
		lower := strings.ToLower(name)
		if !validGitHubRepository(name) || json.Unmarshal(rawID, &id) != nil || id <= 0 || ids[id] || names[lower] {
			return nil, false
		}
		repositories[name], ids[id] = id, true
		names[lower] = true
	}
	return repositories, true
}

func validGitHubRepository(name string) bool {
	return len(name) <= 1024 && strings.Count(name, "/") == 1 && !strings.Contains(name, "*") && validPolicyPattern("genericgit", name)
}

func validGitHubAppID(value string) bool {
	id, err := strconv.ParseInt(value, 10, 64)
	return err == nil && id > 0 && strconv.FormatInt(id, 10) == value
}

func adminGitHubAPIBase(raw, cloneBase string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if !safeProviderURL(raw) || len(raw) > 2048 {
		return "", false
	}
	api, _ := url.Parse(raw)
	if api.RawPath != "" {
		return "", false
	}
	api.Host = strings.ToLower(api.Host)
	api.Path = strings.TrimSuffix(api.Path, "/")
	if api.String() == githubapp.DefaultBaseURL {
		return githubapp.DefaultBaseURL, true
	}
	clone, err := url.Parse(cloneBase)
	if err == nil && clone.Scheme == "https" && strings.EqualFold(api.Host, clone.Host) && api.Path == "/api/v3" {
		return api.String(), true
	}
	return "", false
}

func effectiveGitHubAPIBase(base string) string {
	if base == "" {
		return githubapp.DefaultBaseURL
	}
	return strings.TrimRight(base, "/")
}

func (r *Runtime) updateProviderConfig(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Config json.RawMessage `json:"config"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	id := req.PathValue("id")
	if !r.adminTransact(w, req, audit.Event{Action: "provider.config_updated", ProviderID: id}, func(tx *sql.Tx) error {
		var kind, base, raw string
		err := tx.QueryRowContext(req.Context(), `SELECT kind,base_url,config_json FROM providers WHERE id=?`, id).Scan(&kind, &base, &raw)
		if err == sql.ErrNoRows {
			return apiError(404, "provider_not_found")
		}
		if err != nil {
			return err
		}
		config, ok := parseAdminProviderConfig(kind, base, input.Config)
		if !ok {
			return apiError(400, "invalid_provider_config")
		}
		var previous providerRuntimeConfig
		if err := json.Unmarshal([]byte(raw), &previous); err != nil && kind == "githubapp" {
			return apiError(409, "provider_config_unreadable")
		}
		if kind == "githubapp" {
			for name, repoID := range previous.Repositories {
				if repoID <= 0 || !validGitHubRepository(name) {
					continue
				}
				if config.Repositories[name] != repoID {
					return apiError(409, "provider_repository_binding_conflict")
				}
				if effectiveGitHubAPIBase(previous.APIBaseURL) != effectiveGitHubAPIBase(config.APIBaseURL) {
					return apiError(409, "provider_api_base_conflict")
				}
			}
		}
		if kind == "registry" && normalCatalogDriver(previous.Driver) != normalCatalogDriver(config.Driver) {
			return apiError(409, "provider_driver_conflict")
		}
		config.AllowPrivateNetwork = previous.AllowPrivateNetwork
		config.ModelAnonymous = previous.ModelAnonymous
		encoded, err := json.Marshal(config)
		if err != nil {
			return err
		}
		return requireAffected(tx.ExecContext(req.Context(), `UPDATE providers SET config_json=?,updated_at=? WHERE id=?`, string(encoded), time.Now().Unix(), id))
	}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validGitUsername(name string) bool {
	if name == "" || len(name) > 255 || strings.ContainsAny(name, "\x00\r\n: /@") {
		return false
	}
	for _, r := range name {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

func normalCatalogDriver(driver string) string {
	if driver == "" {
		return "npm"
	}
	return driver
}
