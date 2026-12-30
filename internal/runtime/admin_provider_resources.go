// Admin provider resources lists exact catalog names without granting access.
package runtime

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"unicode"

	"github.com/bloodarea/hufu/internal/audit"
)

const providerResourceResultLimit = 50
const providerResourceExistingLimit = 201

type providerResourceSuggestion struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Source string `json:"source"`
}

type providerResourceResult struct {
	Items    []providerResourceSuggestion `json:"items"`
	Complete bool                         `json:"complete"`
	Reason   string                       `json:"reason,omitempty"`
}

// getProviderResources only projects exact grantable names. It neither grants a
// permission nor uses historical wildcard policies as resource names.
func (r *Runtime) getProviderResources(w http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")
	query := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("q")))
	if len(query) > 160 || strings.IndexFunc(query, unicode.IsControl) >= 0 {
		adminError(w, 400, "invalid_query")
		return
	}
	ctx := req.Context()
	var kind, status, base, raw string
	err := r.db.QueryRowContext(ctx, `SELECT kind,status,base_url,config_json FROM providers WHERE id=?`, id).Scan(&kind, &status, &base, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		adminError(w, 404, "provider_not_found")
		return
	}
	var cfg providerRuntimeConfig
	if err != nil || json.Unmarshal([]byte(raw), &cfg) != nil {
		adminError(w, 503, "provider_unavailable")
		return
	}
	canonicalKind := kind
	if kind == "githubapp" || kind == "oauth2git" {
		canonicalKind = "genericgit"
	}
	result := providerResourceResult{Items: make([]providerResourceSuggestion, 0), Reason: "inventory_unavailable"}
	byName := make(map[string]providerResourceSuggestion)
	add := func(name, source string) {
		if !exactCatalogName(canonicalKind, cfg.Driver, name) {
			return
		}
		if kind == "githubapp" && (!validGitHubRepository(name) || cfg.Repositories[name] <= 0) {
			return
		}
		if query != "" && !strings.Contains(strings.ToLower(name), query) {
			return
		}
		if _, found := byName[name]; !found {
			byName[name] = providerResourceSuggestion{Name: name, Label: name, Source: source}
		}
	}
	if status != "active" {
		result.Reason = "provider_inactive"
		adminJSON(w, 200, result)
		return
	}
	switch kind {
	case "githubapp":
		// The numeric IDs in this map, not the App's entire installation, are what
		// the write-side grant validator accepts.
		for name := range cfg.Repositories {
			add(name, "registered")
		}
		result.Complete = true
		if len(cfg.Repositories) == 0 {
			result.Reason = "register_repositories_first"
		} else {
			result.Reason = ""
		}
	case "vaultdyn":
		add(cfg.Role, "registered")
		result.Complete = cfg.Role != ""
		if result.Complete {
			result.Reason = ""
		}
	default:
		upstream, complete, reason := r.providerResourceUpstream(ctx, id, kind, base, query, cfg)
		for _, name := range upstream {
			add(name, "upstream")
		}
		result.Complete = complete
		if complete || reason != "" {
			result.Reason = reason
		}
		// Names explicitly declared by an administrator are useful even when a
		// registry cannot enumerate all packages, including unpublished packages.
		// Their source is distinct from actual upstream discovery.
		declared, err := registeredNames(ctx, r.db, id)
		if err != nil {
			adminError(w, 503, "provider_resources_unavailable")
			return
		}
		for _, name := range declared {
			add(name, "declared")
		}
		// Previous exact permissions are a fallback, not up-to-date upstream proof.
		// Once upstream produced a complete listing, don't revive names it omitted.
		if !complete {
			rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT resource_pattern FROM policies WHERE provider_id=? AND instr(lower(resource_pattern),?)>0 ORDER BY resource_pattern LIMIT ?`, id, query, providerResourceExistingLimit)
			if err != nil {
				adminError(w, 503, "provider_resources_unavailable")
				return
			}
			defer rows.Close()
			for rows.Next() {
				var name string
				if rows.Scan(&name) != nil {
					adminError(w, 503, "provider_resources_unavailable")
					return
				}
				add(name, "existing")
			}
			if rows.Err() != nil {
				adminError(w, 503, "provider_resources_unavailable")
				return
			}
		}
	}
	all := make([]providerResourceSuggestion, 0, len(byName))
	for _, v := range byName {
		all = append(all, v)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	if len(all) > providerResourceResultLimit {
		all = all[:providerResourceResultLimit]
		result.Complete = false
		result.Reason = "too_many_resources"
	}
	result.Items = all
	w.Header().Set("Cache-Control", "no-store")
	adminJSON(w, 200, result)
}

const maxRegisteredResources = 200

func exactCatalogName(kind, driver, name string) bool {
	return name != "" && name == strings.TrimSpace(name) && len(name) <= 512 &&
		!strings.ContainsAny(name, "*?[]") && strings.IndexFunc(name, unicode.IsControl) < 0 &&
		validPolicyPatternDriver(kind, driver, name)
}

type catalogQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func registeredNames(ctx context.Context, db catalogQuerier, id string) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM provider_resource_catalog WHERE provider_id=? ORDER BY name LIMIT ?", id, maxRegisteredResources)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := make([]string, 0)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (r *Runtime) getRegisteredResources(w http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")
	var kind string
	err := r.db.QueryRowContext(req.Context(), "SELECT kind FROM providers WHERE id=?", id).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		adminError(w, 404, "provider_not_found")
		return
	}
	if err != nil {
		adminError(w, 503, "provider_unavailable")
		return
	}
	names, err := registeredNames(req.Context(), r.db, id)
	if err != nil {
		adminError(w, 503, "provider_resources_unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	adminJSON(w, 200, names)
}

func (r *Runtime) registerResources(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Names []string `json:"names"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	if len(input.Names) == 0 || len(input.Names) > maxRegisteredResources {
		adminError(w, 400, "invalid_catalog_names")
		return
	}
	id := req.PathValue("id")
	if !r.adminTransact(w, req, audit.Event{Action: "provider.resources_registered", ProviderID: id}, func(tx *sql.Tx) error {
		var kind, raw string
		err := tx.QueryRowContext(req.Context(), "SELECT kind,config_json FROM providers WHERE id=?", id).Scan(&kind, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return apiError(404, "provider_not_found")
		}
		if err != nil {
			return err
		}
		if kind == "githubapp" || kind == "vaultdyn" {
			return apiError(400, "catalog_managed_by_provider")
		}
		if kind == "oauth2git" {
			kind = "genericgit"
		}
		var cfg providerRuntimeConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return err
		}
		for _, name := range input.Names {
			if !exactCatalogName(kind, cfg.Driver, name) {
				return apiError(400, "invalid_catalog_names")
			}
			if _, err := tx.ExecContext(req.Context(), "INSERT INTO provider_resource_catalog (provider_id,name) VALUES (?,?) ON CONFLICT DO NOTHING", id, name); err != nil {
				return err
			}
		}
		var count int
		if err := tx.QueryRowContext(req.Context(), "SELECT count(*) FROM provider_resource_catalog WHERE provider_id=?", id).Scan(&count); err != nil {
			return err
		}
		if count > maxRegisteredResources {
			return apiError(409, "catalog_limit")
		}
		return nil
	}) {
		return
	}
	w.WriteHeader(204)
}

func (r *Runtime) unregisterResource(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Name string `json:"name"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	if input.Name == "" || len(input.Name) > 512 {
		adminError(w, 400, "invalid_catalog_names")
		return
	}
	id := req.PathValue("id")
	if !r.adminTransact(w, req, audit.Event{Action: "provider.resource_unregistered", ProviderID: id}, func(tx *sql.Tx) error {
		return requireAffected(tx.ExecContext(req.Context(), "DELETE FROM provider_resource_catalog WHERE provider_id=? AND name=?", id, input.Name))
	}) {
		return
	}
	w.WriteHeader(204)
}
