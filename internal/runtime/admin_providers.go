// Provider Admin handlers store write-only credentials with per-row envelope encryption.
// GET projects only supported public configuration and never selects credential envelopes.
// Deleting referenced/history-bearing providers fails closed.
package runtime

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/google/uuid"
)

type adminProviderView struct {
	admin.ProviderView
	Kind       string              `json:"kind"`
	BaseURL    string              `json:"base_url"`
	Status     string              `json:"status"`
	Configured bool                `json:"credential_configured"`
	ExpiresAt  int64               `json:"expires_at"`
	CreatedAt  int64               `json:"created_at"`
	UpdatedAt  int64               `json:"updated_at"`
	Config     adminProviderConfig `json:"config"`
}

func (r *Runtime) getProviders(w http.ResponseWriter, req *http.Request) {
	page, ok := adminListQuery(w, req, 200, "id", "name", "kind", "base_url")
	if !ok {
		return
	}
	if !r.countAdminList(w, req, "providers", &page) {
		return
	}
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,name,kind,base_url,status,(secrets_ciphertext IS NOT NULL OR secret_backend='vault_kv'),token_expires_at,created_at,updated_at,config_json FROM providers WHERE `+page.where+` ORDER BY created_at,id LIMIT ? OFFSET ?`, page.bounds()...)
	if err != nil {
		adminError(w, 503, "providers_unavailable")
		return
	}
	defer rows.Close()
	result := make([]adminProviderView, 0)
	for rows.Next() {
		var p adminProviderView
		var rawConfig string
		if rows.Scan(&p.ID, &p.Name, &p.Kind, &p.BaseURL, &p.Status, &p.Configured, &p.ExpiresAt, &p.CreatedAt, &p.UpdatedAt, &rawConfig) != nil {
			adminError(w, 503, "providers_unavailable")
			return
		}
		p.Enabled = p.Status == "active"
		// Legacy/corrupt rows must not leak URL userinfo or query credentials either.
		if !safeProviderURL(p.BaseURL) {
			p.BaseURL = ""
		}
		p.Config = publicProviderConfig(p.Kind, p.BaseURL, rawConfig)
		if p.Config.modelAnonymous || p.Config.OCIAnonymous {
			p.Configured = false
		}
		result = append(result, p)
	}
	if rows.Err() != nil {
		adminError(w, 503, "providers_unavailable")
		return
	}
	adminPagedJSON(w, page, "providers", result)
}
func safeProviderURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && !strings.Contains(raw, "#") && u.Opaque == ""
}

type adminProviderInput struct {
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	BaseURL    string          `json:"base_url"`
	Credential string          `json:"credential"`
	Config     json.RawMessage `json:"config"`
}

func (r *Runtime) createProvider(w http.ResponseWriter, req *http.Request) {
	var input adminProviderInput
	if !adminDecode(w, req, &input) {
		return
	}
	defer func() { input.Credential = "" }()
	if input.Kind == "npm" {
		input.Kind = "registry"
	}
	if strings.TrimSpace(input.Name) == "" || len(input.Name) > 255 || !safeProviderURL(input.BaseURL) || len(input.Credential) > 48<<10 {
		adminError(w, 400, "invalid_provider")
		return
	}
	switch input.Kind {
	case "genericgit", "githubapp", "registry", "oauth2git", "vaultdyn":
	default:
		adminError(w, 400, "unsupported_provider_kind")
		return
	}
	config := providerRuntimeConfig{}
	if input.Config != nil {
		var ok bool
		config, ok = parseAdminProviderConfig(input.Kind, input.BaseURL, input.Config)
		if !ok {
			adminError(w, 400, "invalid_provider_config")
			return
		}
	}
	if resource.IsModelDriver(config.Driver) {
		if input.Credential == "" {
			input.Credential = anonymousModelCredential
			config.ModelAnonymous = true
		} else if !validModelCredential(input.Credential) {
			adminError(w, 400, "invalid_credential")
			return
		}
	} else if config.Driver == "oci" && input.Credential == "" {
		input.Credential = anonymousOCICredential
		config.OCIAnonymous = true
	} else if input.Credential == "" {
		adminError(w, 400, "invalid_provider")
		return
	}
	rawConfig, err := json.Marshal(config)
	if err != nil {
		adminError(w, 503, "providers_unavailable")
		return
	}
	id := uuid.NewString()
	envelope, err := r.encryptProvider(req, id, input.Credential)
	if err != nil {
		adminError(w, 503, "credential_encryption_failed")
		return
	}
	if !r.adminTransact(w, req, audit.Event{Action: "provider.created"}, func(tx *sql.Tx) error {
		var existing int
		if err := tx.QueryRowContext(req.Context(), `SELECT count(*) FROM providers WHERE name=?`, input.Name).Scan(&existing); err != nil {
			return err
		}
		if existing != 0 {
			return apiError(409, "provider_name_conflict")
		}
		now := time.Now().Unix()
		_, err := tx.ExecContext(req.Context(), `INSERT INTO providers(id,name,kind,base_url,config_json,dek_wrapped,dek_wrapped_nonce,secrets_ciphertext,secrets_nonce,kek_version,crypto_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, input.Name, input.Kind, input.BaseURL, string(rawConfig), envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce, envelope.KEKVersion, envelope.CryptoVersion, now, now)
		return err
	}) {
		return
	}
	adminJSON(w, 201, struct {
		ID string `json:"id"`
	}{id})
}
func (r *Runtime) encryptProvider(req *http.Request, id, credential string) (secret.Envelope, error) {
	return r.encryptProviderContext(req.Context(), id, []byte(credential))
}
func (r *Runtime) encryptProviderContext(ctx context.Context, id string, plaintext []byte) (secret.Envelope, error) {
	defer clear(plaintext)
	aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", r.cfg.KEKVersion)
	if err != nil {
		return secret.Envelope{}, err
	}
	return secret.Encrypt(ctx, r.keys, aad, plaintext)
}
func (r *Runtime) replaceProviderCredentials(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Credential string `json:"credential"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	defer func() { input.Credential = "" }()
	if input.Credential == "" || len(input.Credential) > 48<<10 {
		adminError(w, 400, "invalid_credential")
		return
	}
	id := req.PathValue("id")
	envelope, err := r.encryptProvider(req, id, input.Credential)
	if err != nil {
		adminError(w, 503, "credential_encryption_failed")
		return
	}
	if !r.adminTransact(w, req, audit.Event{Action: "provider.credentials_replaced"}, func(tx *sql.Tx) error {
		var backend string
		var driver sql.NullString
		err := tx.QueryRowContext(req.Context(), `SELECT secret_backend,json_extract(config_json,'$.driver') FROM providers WHERE id=?`, id).Scan(&backend, &driver)
		if err == sql.ErrNoRows {
			return apiError(404, "provider_not_found")
		}
		if err != nil {
			return err
		}
		if backend != "sqlite" {
			return apiError(409, "external_backend_managed")
		}
		if resource.IsModelDriver(driver.String) && !validModelCredential(input.Credential) {
			return apiError(400, "invalid_credential")
		}
		if resource.IsModelDriver(driver.String) || driver.String == "oci" {
			// Supplying a credential converts a public-only provider to
			// authenticated mode without changing any device grants.
			return requireAffected(tx.ExecContext(req.Context(), `UPDATE providers SET dek_wrapped=?,dek_wrapped_nonce=?,secrets_ciphertext=?,secrets_nonce=?,kek_version=?,crypto_version=?,updated_at=?,config_json=json_remove(config_json,'$.model_anonymous','$.oci_anonymous') WHERE id=?`, envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce, envelope.KEKVersion, envelope.CryptoVersion, time.Now().Unix(), id))
		}
		return requireAffected(tx.ExecContext(req.Context(), `UPDATE providers SET dek_wrapped=?,dek_wrapped_nonce=?,secrets_ciphertext=?,secrets_nonce=?,kek_version=?,crypto_version=?,updated_at=? WHERE id=?`, envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce, envelope.KEKVersion, envelope.CryptoVersion, time.Now().Unix(), id))
	}) {
		return
	}
	w.WriteHeader(204)
}
func (r *Runtime) deleteProvider(w http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")
	if !r.adminTransact(w, req, audit.Event{Action: "provider.deleted"}, func(tx *sql.Tx) error {
		var refs int
		if err := tx.QueryRowContext(req.Context(), `SELECT (SELECT count(*) FROM policies WHERE provider_id=?)+(SELECT count(*) FROM active_credentials WHERE provider_id=?)`, id, id).Scan(&refs); err != nil {
			return err
		}
		if refs != 0 {
			return apiError(409, "provider_in_use")
		}
		// ON DELETE SET NULL would UPDATE append-only audit rows; retain that history.
		if err := tx.QueryRowContext(req.Context(), `SELECT count(*) FROM audit_logs WHERE provider_id=?`, id).Scan(&refs); err != nil {
			return err
		}
		if refs != 0 {
			return apiError(409, "provider_audit_history_retained")
		}
		return requireAffected(tx.ExecContext(req.Context(), `DELETE FROM providers WHERE id=?`, id))
	}) {
		return
	}
	w.WriteHeader(204)
}

// updateProviderStatus changes admission for new resource requests. It preserves
// configuration and grants, and neither terminates existing streams nor revokes
// credentials previously issued by an upstream.
func (r *Runtime) updateProviderStatus(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	if input.Enabled == nil {
		adminError(w, 400, "invalid_provider_status")
		return
	}
	r.adminMutationMu.Lock()
	defer r.adminMutationMu.Unlock()
	id := req.PathValue("id")
	var current string
	err := r.db.QueryRowContext(req.Context(), `SELECT status FROM providers WHERE id=?`, id).Scan(&current)
	if err == sql.ErrNoRows {
		adminError(w, 404, "provider_not_found")
		return
	}
	if err != nil {
		adminError(w, 503, "provider_read_failed")
		return
	}
	target, action := "disabled", "provider.paused"
	if *input.Enabled {
		target, action = "active", "provider.resumed"
	}
	if current != "disabled" && current != "active" {
		adminError(w, 409, "invalid_provider_transition")
		return
	}
	if current == target {
		w.WriteHeader(204)
		return
	}
	if r.adminTransact(w, req, audit.Event{Action: action, Resource: id}, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(req.Context(), `UPDATE providers SET status=?,updated_at=? WHERE id=? AND status=?`, target, time.Now().Unix(), id, current)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return apiError(409, "invalid_provider_transition")
		}
		return nil
	}) {
		w.WriteHeader(204)
	}
}
