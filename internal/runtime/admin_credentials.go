// The Admin credential ledger exposes lifecycle metadata only, never encrypted handles or errors from upstream.
// Manual retries are durable audited queue writes; an unavailable worker is reported explicitly after commit.
package runtime

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
)

type adminCredentialView struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	DeviceID        string `json:"device_id"`
	ProviderID      string `json:"provider_id"`
	Resource        string `json:"resource"`
	RevokeSupported bool   `json:"revoke_supported"`
	Status          string `json:"status"`
	IssuedAt        int64  `json:"issued_at"`
	ExpiresAt       int64  `json:"expires_at"`
	RetryCount      int    `json:"retry_count"`
	NextRetryAt     int64  `json:"next_retry_at"`
}

func (r *Runtime) getCredentials(w http.ResponseWriter, req *http.Request) {
	page, ok := adminListQuery(w, req, 500, "id", "credential_type", "device_id", "provider_id", "resource", "status")
	if !ok {
		return
	}
	page.where += " AND status IN ('active','revoke_pending','revoke_unsupported')"
	if !r.countAdminList(w, req, "active_credentials", &page) {
		return
	}
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,credential_type,device_id,provider_id,resource,revoke_supported,status,issued_at,expires_at,retry_count,next_retry_at FROM active_credentials WHERE `+page.where+` ORDER BY issued_at DESC,id LIMIT ? OFFSET ?`, page.bounds()...)
	if err != nil {
		adminError(w, 503, "credential_ledger_unavailable")
		return
	}
	defer rows.Close()
	result := make([]adminCredentialView, 0)
	for rows.Next() {
		var c adminCredentialView
		if rows.Scan(&c.ID, &c.Kind, &c.DeviceID, &c.ProviderID, &c.Resource, &c.RevokeSupported, &c.Status, &c.IssuedAt, &c.ExpiresAt, &c.RetryCount, &c.NextRetryAt) != nil {
			adminError(w, 503, "credential_ledger_unavailable")
			return
		}
		result = append(result, c)
	}
	if rows.Err() != nil {
		adminError(w, 503, "credential_ledger_unavailable")
		return
	}
	adminPagedJSON(w, page, "credentials", result)
}
func (r *Runtime) retryCredentialRevoke(w http.ResponseWriter, req *http.Request) {
	r.adminMutationMu.Lock()
	defer r.adminMutationMu.Unlock()
	var deviceID string
	if !r.adminTransact(w, req, audit.Event{Action: "credential.retry_revoke"}, func(tx *sql.Tx) error {
		var supported bool
		var status string
		err := tx.QueryRowContext(req.Context(), `SELECT device_id,revoke_supported,status FROM active_credentials WHERE id=?`, req.PathValue("id")).Scan(&deviceID, &supported, &status)
		if err == sql.ErrNoRows {
			return apiError(404, "credential_not_found")
		}
		if err != nil {
			return err
		}
		if !supported {
			return apiError(409, "credential_not_revocable")
		}
		if status != "active" && status != "revoke_pending" {
			return apiError(409, "credential_not_retryable")
		}
		return requireAffected(tx.ExecContext(req.Context(), `UPDATE active_credentials SET status='revoke_pending',next_retry_at=?,last_error='' WHERE id=?`, time.Now().Unix(), req.PathValue("id")))
	}) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 2*time.Second)
	defer cancel()
	if (runtimeCredentialRevoker{r}).Wake(ctx, deviceID) != nil {
		r.lifecycleEffectPending(ctx, deviceID)
		adminError(w, 503, "state_committed_effect_pending")
		return
	}
	w.WriteHeader(204)
}
