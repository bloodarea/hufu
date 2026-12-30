// Device Admin writes validate and audit atomically before registry effects.
// A committed state cannot be rolled back if a closer/worker fails; report pending effects and audit ERROR.
package runtime

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/credentials"
	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"
)

type adminApprovalAttempt struct {
	failures int
	until    time.Time
}

// approveDevice uses the bind v1 HKDF/HMAC contract. bind.Service owns its own Tx,
// so this HTTP adapter duplicates only the persistence boundary to include the injected Writer.
func (r *Runtime) approveDevice(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Code string `json:"code"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	defer func() { input.Code = "" }()
	if len(input.Code) != 8 {
		adminError(w, 400, "invalid_bind_code")
		return
	}
	for _, c := range input.Code {
		if c < '0' || c > '9' {
			adminError(w, 400, "invalid_bind_code")
			return
		}
	}
	r.adminMutationMu.Lock()
	defer r.adminMutationMu.Unlock()
	ip, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		adminError(w, 400, "invalid_source")
		return
	}
	now := time.Now()
	if r.approvalFailures == nil {
		r.approvalFailures = make(map[string]adminApprovalAttempt)
	}
	for key, state := range r.approvalFailures {
		if !now.Before(state.until) {
			delete(r.approvalFailures, key)
		}
	}
	attempt := r.approvalFailures[ip]
	if attempt.failures >= 5 || (attempt.failures == 0 && len(r.approvalFailures) >= 4096) {
		adminError(w, 429, "bind_approval_rate_limited")
		return
	}
	key, err := r.keys.Key(req.Context(), r.cfg.KEKVersion)
	if err != nil {
		adminError(w, 503, "bind_verification_unavailable")
		return
	}
	defer clear(key)
	pepper := make([]byte, sha256.Size)
	defer clear(pepper)
	if _, err = io.ReadFull(hkdf.New(sha256.New, key, nil, []byte("hufu/bind-code/v1")), pepper); err != nil {
		adminError(w, 503, "bind_verification_unavailable")
		return
	}
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(input.Code))
	digest := mac.Sum(nil)
	defer clear(digest)
	deviceID := uuid.NewString()
	requestID := req.PathValue("id")
	ok := r.adminTransact(w, req, audit.Event{Action: "device_bind_approved", DeviceID: deviceID}, func(tx *sql.Tx) error {
		var stored, publicKey []byte
		var fingerprint, hostname, osName, arch, status string
		var expires int64
		err := tx.QueryRowContext(req.Context(), `SELECT code_hash,pubkey_ed25519,fingerprint,hostname,os,arch,status,expires_at FROM device_bind_requests WHERE id=?`, requestID).Scan(&stored, &publicKey, &fingerprint, &hostname, &osName, &arch, &status, &expires)
		if err == sql.ErrNoRows {
			return apiError(409, "bind_request_unavailable")
		}
		if err != nil {
			return err
		}
		if !hmac.Equal(stored, digest) {
			return apiError(403, "bind_code_mismatch")
		}
		// Checking the conditional UPDATE's affected count also rejects replay and expiry.
		result, err := tx.ExecContext(req.Context(), `UPDATE device_bind_requests SET status='approved',consumed_at=? WHERE id=? AND status='pending' AND expires_at>?`, now.Unix(), requestID, now.Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return apiError(409, "bind_request_unavailable")
		}
		var existing int
		if err := tx.QueryRowContext(req.Context(), `SELECT count(*) FROM devices WHERE fingerprint=?`, fingerprint).Scan(&existing); err != nil {
			return err
		}
		if existing != 0 {
			return apiError(409, "device_already_enrolled")
		}
		if len(publicKey) != 32 {
			return apiError(409, "invalid_bind_identity")
		}
		name := hostname
		if name == "" {
			name = fingerprint
		}
		if _, err = tx.ExecContext(req.Context(), `INSERT INTO devices(id,name,hostname,os,arch,pubkey_ed25519,fingerprint,status,created_at) VALUES(?,?,?,?,?,?,?,'active',?)`, deviceID, name, hostname, osName, arch, publicKey, fingerprint, now.Unix()); err != nil {
			return err
		}
		_, err = tx.ExecContext(req.Context(), `UPDATE device_bind_requests SET approved_device_id=? WHERE id=?`, deviceID, requestID)
		// Approval deliberately never inserts/enables a policy.
		return err
	})
	if !ok {
		// Bound repeated failed approvals without retaining submitted codes.
		attempt.failures++
		if attempt.until.IsZero() {
			attempt.until = now.Add(5 * time.Minute)
		}
		r.approvalFailures[ip] = attempt
		return
	}
	delete(r.approvalFailures, ip)
	adminJSON(w, 200, struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}{deviceID, "active"})
}

func (r *Runtime) pauseDevice(w http.ResponseWriter, req *http.Request) {
	r.changeAdminDevice(w, req, "pause")
}
func (r *Runtime) resumeDevice(w http.ResponseWriter, req *http.Request) {
	r.changeAdminDevice(w, req, "resume")
}
func (r *Runtime) revokeDevice(w http.ResponseWriter, req *http.Request) {
	r.changeAdminDevice(w, req, "revoke")
}
func (r *Runtime) changeAdminDevice(w http.ResponseWriter, req *http.Request, operation string) {
	r.adminMutationMu.Lock()
	defer r.adminMutationMu.Unlock()
	id := req.PathValue("id")
	target := "active"
	if operation == "pause" {
		target = "paused"
	}
	if operation == "revoke" {
		target = "revoked"
	}
	if !r.adminTransact(w, req, audit.Event{Action: "device." + operation, DeviceID: id}, func(tx *sql.Tx) error {
		var current string
		err := tx.QueryRowContext(req.Context(), `SELECT status FROM devices WHERE id=?`, id).Scan(&current)
		if err == sql.ErrNoRows {
			return apiError(404, "device_not_found")
		}
		if err != nil {
			return err
		}
		if current == "revoked" && operation != "revoke" {
			return apiError(409, "device_revoked_terminal")
		}
		if operation != "revoke" && current != "active" && current != "paused" {
			return apiError(409, "invalid_device_transition")
		}
		now := time.Now().Unix()
		if target == "revoked" {
			if _, err := tx.ExecContext(req.Context(), `UPDATE devices SET status='revoked',revoked_at=COALESCE(revoked_at,?) WHERE id=?`, now, id); err != nil {
				return err
			}
			_, err := tx.ExecContext(req.Context(), `UPDATE active_credentials SET status='revoke_pending',next_retry_at=?,last_error='' WHERE device_id=? AND revoke_supported=1 AND status='active'`, now, id)
			return err
		}
		return requireAffected(tx.ExecContext(req.Context(), `UPDATE devices SET status=? WHERE id=?`, target, id))
	}) {
		return
	}
	// The authoritative status and audit have committed. The existing Service repeats
	// that idempotent transition under its admission mutex to detach sessions/flows.
	// Failure must not undo durable status; emit ERROR for operator/worker compensation.
	effectCtx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 2*time.Second)
	defer cancel()
	var effectErr error
	switch operation {
	case "pause":
		effectErr = r.credentialService.Pause(effectCtx, id)
	case "resume":
		effectErr = r.credentialService.Resume(effectCtx, id)
	case "revoke":
		effectErr = r.credentialService.Revoke(effectCtx, id)
	}
	if effectErr != nil {
		r.lifecycleEffectPending(effectCtx, id)
		adminError(w, 503, "state_committed_effect_pending")
		return
	}
	w.WriteHeader(204)
}
func (r *Runtime) lifecycleEffectPending(ctx context.Context, deviceID string) {
	_, _ = r.writer.Transact(ctx, r.db, audit.Event{ActorType: "admin", DeviceID: deviceID, Action: "device.lifecycle_effect_pending", Decision: "ERROR", Reason: "state_committed_effect_pending"}, func(*sql.Tx) error { return nil })
}

type runtimeCredentialRevoker struct{ runtime *Runtime }

func (a runtimeCredentialRevoker) Wake(ctx context.Context, deviceID string) error {
	if worker, ok := a.runtime.cfg.CredentialWorker.(credentials.Revoker); ok {
		return worker.Wake(ctx, deviceID)
	}
	var pending int
	if err := a.runtime.db.QueryRowContext(ctx, `SELECT count(*) FROM active_credentials WHERE device_id=? AND status='revoke_pending'`, deviceID).Scan(&pending); err != nil {
		return err
	}
	if pending == 0 {
		return nil
	}
	return errors.New("runtime: revocation worker unavailable; durable queue retained")
}

func (r *Runtime) rejectDeviceBind(w http.ResponseWriter, req *http.Request) {
	r.adminMutationMu.Lock()
	defer r.adminMutationMu.Unlock()
	id := req.PathValue("id")
	now := time.Now().Unix()
	if r.adminTransact(w, req, audit.Event{Action: "device.bind_reject", Resource: id}, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(req.Context(), `UPDATE device_bind_requests SET status='rejected',consumed_at=? WHERE id=? AND status='pending' AND expires_at>?`, now, id, now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return apiError(409, "bind_request_unavailable")
		}
		return nil
	}) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (r *Runtime) renameDevice(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Name string `json:"name"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.ContainsRune(name, utf8.RuneError) || strings.IndexFunc(name, func(c rune) bool {
		return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || unicode.Is(unicode.Zl, c) || unicode.Is(unicode.Zp, c)
	}) >= 0 {
		adminError(w, 400, "invalid_device_name")
		return
	}
	r.adminMutationMu.Lock()
	defer r.adminMutationMu.Unlock()
	id := req.PathValue("id")
	var current string
	err := r.db.QueryRowContext(req.Context(), `SELECT name FROM devices WHERE id=?`, id).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		adminError(w, 404, "record_not_found")
		return
	}
	if err != nil {
		adminError(w, 503, "device_read_failed")
		return
	}
	if name == current {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.adminTransact(w, req, audit.Event{Action: "device.rename", DeviceID: id}, func(tx *sql.Tx) error {
		return requireAffected(tx.ExecContext(req.Context(), `UPDATE devices SET name=? WHERE id=?`, name, id))
	}) {
		w.WriteHeader(http.StatusNoContent)
	}
}
