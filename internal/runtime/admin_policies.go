// Policy handlers accept explicit canonical allow grants only; read never implies write.
// Reference checks and policy mutations share the mandatory audit transaction.
package runtime

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/google/uuid"
)

type adminPolicyView struct {
	ID              string   `json:"id"`
	DeviceID        string   `json:"device_id"`
	ProviderID      string   `json:"provider_id"`
	ResourcePattern string   `json:"resource_pattern"`
	Actions         []string `json:"actions"`
	RouteMode       string   `json:"route_mode"`
	MaxTTLSec       int      `json:"max_ttl_sec"`
	Enabled         bool     `json:"enabled"`
}

func (r *Runtime) getPolicies(w http.ResponseWriter, req *http.Request) {
	page, ok := adminListQuery(w, req, 500, "id", "device_id", "provider_id", "resource_pattern")
	if !ok {
		return
	}
	if !r.countAdminList(w, req, "policies", &page) {
		return
	}
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,enabled FROM policies WHERE `+page.where+` ORDER BY created_at,id LIMIT ? OFFSET ?`, page.bounds()...)
	if err != nil {
		adminError(w, 503, "policies_unavailable")
		return
	}
	defer rows.Close()
	result := make([]adminPolicyView, 0)
	for rows.Next() {
		var p adminPolicyView
		var raw string
		if rows.Scan(&p.ID, &p.DeviceID, &p.ProviderID, &p.ResourcePattern, &raw, &p.RouteMode, &p.MaxTTLSec, &p.Enabled) != nil || json.Unmarshal([]byte(raw), &p.Actions) != nil {
			adminError(w, 503, "policies_unavailable")
			return
		}
		result = append(result, p)
	}
	if rows.Err() != nil {
		adminError(w, 503, "policies_unavailable")
		return
	}
	adminPagedJSON(w, page, "policies", result)
}
func (r *Runtime) createPolicy(w http.ResponseWriter, req *http.Request) { r.savePolicy(w, req, false) }
func (r *Runtime) updatePolicy(w http.ResponseWriter, req *http.Request) { r.savePolicy(w, req, true) }
func (r *Runtime) savePolicy(w http.ResponseWriter, req *http.Request, update bool) {
	// Separate input excludes a client-selected id and prevents accidental mass assignment.
	var input struct {
		DeviceID        string   `json:"device_id"`
		ProviderID      string   `json:"provider_id"`
		ResourcePattern string   `json:"resource_pattern"`
		Actions         []string `json:"actions"`
		RouteMode       string   `json:"route_mode"`
		MaxTTLSec       *int     `json:"max_ttl_sec"`
		Enabled         *bool    `json:"enabled"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	if input.DeviceID == "" || input.ProviderID == "" || len(input.ResourcePattern) > 1024 || len(input.Actions) == 0 || len(input.Actions) > 4 || input.MaxTTLSec == nil || *input.MaxTTLSec < 0 || *input.MaxTTLSec > 3600 || input.Enabled == nil {
		adminError(w, 400, "invalid_policy")
		return
	}
	if input.RouteMode != "proxy" && input.RouteMode != "short_token" && input.RouteMode != "vault_lease" {
		adminError(w, 400, "invalid_route_mode")
		return
	}
	id := req.PathValue("id")
	action := "policy.updated"
	if !update {
		id = uuid.NewString()
		action = "policy.created"
	}
	if !r.adminTransact(w, req, audit.Event{Action: action}, func(tx *sql.Tx) error {
		var kind, status, providerConfig string
		var driver sql.NullString
		err := tx.QueryRowContext(req.Context(), `SELECT kind,status,json_extract(config_json,'$.driver'),config_json FROM providers WHERE id=?`, input.ProviderID).Scan(&kind, &status, &driver, &providerConfig)
		if err == sql.ErrNoRows {
			return apiError(409, "provider_not_found")
		}
		if err != nil {
			return err
		}
		var deviceStatus string
		err = tx.QueryRowContext(req.Context(), `SELECT status FROM devices WHERE id=?`, input.DeviceID).Scan(&deviceStatus)
		if err == sql.ErrNoRows {
			return apiError(409, "device_not_found")
		}
		if err != nil {
			return err
		}
		if deviceStatus == "revoked" {
			return apiError(409, "device_revoked")
		}
		canonicalKind := kind
		if kind == "githubapp" || kind == "oauth2git" {
			canonicalKind = "genericgit"
		}
		// A dynamic engine issues credentials rather than proxying a resource,
		// so its policy names a role path and carries the lease actions.
		if kind == "vaultdyn" {
			canonicalKind = "vaultdyn"
		}
		if (kind == "githubapp" && !validGitHubRepository(input.ResourcePattern)) ||
			!validPolicyPatternDriver(canonicalKind, driver.String, input.ResourcePattern) {
			return apiError(400, "invalid_resource_pattern")
		}
		if kind == "githubapp" && *input.Enabled {
			var cfg providerRuntimeConfig
			if json.Unmarshal([]byte(providerConfig), &cfg) != nil || cfg.Repositories[input.ResourcePattern] <= 0 {
				return apiError(409, "provider_repository_not_registered")
			}
		}
		seen := map[string]bool{}
		for _, action := range input.Actions {
			valid := validActionFor(canonicalKind, driver.String, action)
			if !valid || seen[action] {
				return apiError(400, "invalid_policy_actions")
			}
			seen[action] = true
		}
		// Each provider kind has exactly one legitimate routing mode: a short
		// ticket is only meaningful for GitHub App, a dynamic engine only leases,
		// and everything else is proxied.
		wantRoute := "proxy"
		switch kind {
		case "githubapp":
			wantRoute = "short_token"
		case "vaultdyn":
			wantRoute = "vault_lease"
		}
		if input.RouteMode != wantRoute {
			return apiError(400, "unsupported_policy_route")
		}
		var duplicate int
		if err := tx.QueryRowContext(req.Context(), `SELECT count(*) FROM policies WHERE device_id=? AND provider_id=? AND resource_pattern=? AND id<>?`, input.DeviceID, input.ProviderID, input.ResourcePattern, id).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate != 0 {
			return apiError(409, "policy_conflict")
		}
		raw, _ := json.Marshal(input.Actions)
		now := time.Now().Unix()
		if update {
			return requireAffected(tx.ExecContext(req.Context(), `UPDATE policies SET device_id=?,provider_id=?,resource_pattern=?,actions_json=?,route_mode=?,max_ttl_sec=?,enabled=?,updated_at=? WHERE id=?`, input.DeviceID, input.ProviderID, input.ResourcePattern, string(raw), input.RouteMode, *input.MaxTTLSec, *input.Enabled, now, id))
		}
		_, err = tx.ExecContext(req.Context(), `INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, id, input.DeviceID, input.ProviderID, input.ResourcePattern, string(raw), input.RouteMode, *input.MaxTTLSec, *input.Enabled, now, now)
		return err
	}) {
		return
	}
	if update {
		w.WriteHeader(204)
	} else {
		adminJSON(w, 201, struct {
			ID string `json:"id"`
		}{id})
	}
}

// validActionFor admits only the exact verbs of the provider's own ecosystem.
// A registry provider's driver decides which verbs exist, so an npm:install grant
// can never be satisfied by a PyPI or OCI request.
func validActionFor(kind, driver, action string) bool {
	if kind == "genericgit" {
		return action == string(resource.GitPull) || action == string(resource.GitPush)
	}
	if kind == "vaultdyn" {
		// A dynamic engine can also revoke its own lease without being granted a
		// broad revoke; both verbs stay explicit.
		return action == string(resource.VaultLeaseIssue) || action == string(resource.VaultLeaseRevoke)
	}
	if kind != "registry" {
		return false
	}
	switch driver {
	case "", "npm":
		return action == string(resource.NPMInstall) || action == string(resource.NPMPublish)
	case "pypi":
		return action == string(resource.PyPIFetch) || action == string(resource.PyPIPublish)
	case "cargo":
		return action == string(resource.CargoFetch) || action == string(resource.CargoPublish)
	case "oci":
		return action == string(resource.OCIPull) || action == string(resource.OCIPush)
	case "maven":
		return action == string(resource.MavenFetch) || action == string(resource.MavenDeploy)
	case "nuget":
		return action == string(resource.NuGetFetch) || action == string(resource.NuGetPush)
	case "gems":
		return action == string(resource.GemsFetch) || action == string(resource.GemsPush)
	case "composer":
		// A Composer mirror is read-only, so there is no write verb to grant.
		return action == string(resource.ComposerFetch)
	case "hex":
		return action == string(resource.HexFetch)
	case "huggingface", "modelscope":
		return action == string(resource.ModelDownload)
	}
	return false
}

func validPolicyPattern(kind, pattern string) bool {
	return validPolicyPatternDriver(kind, "", pattern)
}

func validPolicyPatternDriver(kind, driver, pattern string) bool {
	// The console creates exact Vault role grants, never role wildcards.
	if kind == "vaultdyn" && strings.HasSuffix(pattern, "/*") {
		return false
	}
	return authz.ValidResourcePattern(kind, driver, pattern)
}
func (r *Runtime) deletePolicy(w http.ResponseWriter, req *http.Request) {
	if !r.adminTransact(w, req, audit.Event{Action: "policy.deleted"}, func(tx *sql.Tx) error {
		return requireAffected(tx.ExecContext(req.Context(), `DELETE FROM policies WHERE id=?`, req.PathValue("id")))
	}) {
		return
	}
	w.WriteHeader(204)
}
