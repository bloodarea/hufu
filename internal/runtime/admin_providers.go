// Provider Admin handlers store write-only credentials with per-row envelope encryption.
// GET projects only supported public configuration and never selects credential envelopes.
// Deleting referenced/history-bearing providers fails closed.
package runtime

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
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
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,name,kind,base_url,status,(secrets_ciphertext IS NOT NULL OR secret_backend='vault_kv'),token_expires_at,created_at,updated_at,config_json FROM providers ORDER BY created_at,id LIMIT 200`)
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
		result = append(result, p)
	}
	if rows.Err() != nil {
		adminError(w, 503, "providers_unavailable")
		return
	}
	adminJSON(w, 200, result)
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
	if strings.TrimSpace(input.Name) == "" || len(input.Name) > 255 || !safeProviderURL(input.BaseURL) || len(input.Credential) == 0 || len(input.Credential) > 48<<10 {
		adminError(w, 400, "invalid_provider")
		return
	}
	switch input.Kind {
	case "genericgit", "githubapp", "registry":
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
	aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", r.cfg.KEKVersion)
	if err != nil {
		return secret.Envelope{}, err
	}
	plaintext := []byte(credential)
	defer clear(plaintext)
	return secret.Encrypt(req.Context(), r.keys, aad, plaintext)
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
		err := tx.QueryRowContext(req.Context(), `SELECT secret_backend FROM providers WHERE id=?`, id).Scan(&backend)
		if err == sql.ErrNoRows {
			return apiError(404, "provider_not_found")
		}
		if err != nil {
			return err
		}
		if backend != "sqlite" {
			return apiError(409, "external_backend_managed")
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
