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
)

type adminProviderConfig struct {
	Username       string           `json:"username,omitempty"`
	APIBaseURL     string           `json:"api_base_url,omitempty"`
	AppID          string           `json:"app_id,omitempty"`
	InstallationID int64            `json:"installation_id,omitempty"`
	Repositories   map[string]int64 `json:"repositories,omitempty"`
}

func publicProviderConfig(kind, base, raw string) adminProviderConfig {
	var stored providerRuntimeConfig
	var public adminProviderConfig
	if json.Unmarshal([]byte(raw), &stored) != nil {
		return public
	}
	switch kind {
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

func parseAdminProviderConfig(kind, base string, raw json.RawMessage) (cfg providerRuntimeConfig, ok bool) {
	fields := providerConfigObject(raw)
	if fields == nil {
		return cfg, false
	}
	switch kind {
	case "registry":
		return cfg, len(fields) == 0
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
		cfg.Repositories, ok = parseAdminRepositories(fields["repositories"])
		return cfg, ok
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
	if len(fields) == 0 {
		return nil, false
	}
	repositories := make(map[string]int64, len(fields))
	ids := make(map[int64]bool, len(fields))
	for name, rawID := range fields {
		var id int64
		if !validGitHubRepository(name) || json.Unmarshal(rawID, &id) != nil || id <= 0 || ids[id] {
			return nil, false
		}
		repositories[name], ids[id] = id, true
	}
	return repositories, true
}

func validGitHubRepository(name string) bool {
	return len(name) <= 1024 && !strings.Contains(name, "*") && validPolicyPattern("genericgit", name)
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
		config.AllowPrivateNetwork = previous.AllowPrivateNetwork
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
