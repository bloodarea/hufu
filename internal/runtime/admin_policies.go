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
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,enabled FROM policies ORDER BY created_at,id LIMIT 500`)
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
	adminJSON(w, 200, result)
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
		var kind, status string
		err := tx.QueryRowContext(req.Context(), `SELECT kind,status FROM providers WHERE id=?`, input.ProviderID).Scan(&kind, &status)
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
		if kind == "githubapp" {
			canonicalKind = "genericgit"
		}
		if !validPolicyPattern(canonicalKind, input.ResourcePattern) {
			return apiError(400, "invalid_resource_pattern")
		}
		seen := map[string]bool{}
		for _, action := range input.Actions {
			valid := (canonicalKind == "genericgit" && (action == "git:pull" || action == "git:push")) || (canonicalKind == "registry" && (action == "npm:install" || action == "npm:publish"))
			if !valid || seen[action] {
				return apiError(400, "invalid_policy_actions")
			}
			seen[action] = true
		}
		if (kind == "githubapp" && input.RouteMode != "short_token") || (kind != "githubapp" && input.RouteMode != "proxy") {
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
func validPolicyPattern(kind, pattern string) bool {
	candidate := pattern
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if strings.Contains(prefix, "/") {
			return false
		}
		candidate = prefix + "/hufu-wildcard-check"
	}
	if strings.Contains(candidate, "*") {
		return false
	}
	path, query := "/"+candidate, ""
	if kind == "genericgit" {
		path += "/info/refs"
		query = "service=git-upload-pack"
	}
	canonical, _, err := resource.Resolve(kind, "GET", path, query)
	return err == nil && string(canonical) == candidate
}
func (r *Runtime) deletePolicy(w http.ResponseWriter, req *http.Request) {
	if !r.adminTransact(w, req, audit.Event{Action: "policy.deleted"}, func(tx *sql.Tx) error {
		return requireAffected(tx.ExecContext(req.Context(), `DELETE FROM policies WHERE id=?`, req.PathValue("id")))
	}) {
		return
	}
	w.WriteHeader(204)
}
