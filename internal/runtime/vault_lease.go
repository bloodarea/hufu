// Dynamic-engine lease dispatch: the control-plane counterpart of the short
// token. A device asks for a credential, the server authorizes the bound role,
// Vault issues a lease, and the revocation handle is encrypted into
// active_credentials BEFORE the credential is handed over. A credential the
// server cannot revoke would be worse than none.
//
// 注意事项：遵循 AGENTS.md > .agents/skills/ > 文件头注释；lease_id 与凭据都不
// 得写入日志或审计；回收失败保留 revoke_pending 并重试，不得先标记成功。
package runtime

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/provider/vaultdyn"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/bloodarea/hufu/internal/secret"
)

// leaseRequest names the provider and the verb. The role is never client-supplied:
// it comes from provider metadata, so a device cannot request an ungranted role.
type leaseRequest struct {
	ProviderID string `json:"provider_id"`
	Action     string `json:"action,omitempty"`
	TaskBound  bool   `json:"task_bound,omitempty"`
	// CredentialID identifies the recorded lease; required only for revocation.
	CredentialID string `json:"credential_id,omitempty"`
}

// leaseTestBackend is an explicit opt-in for a loopback Vault stub. Production
// never sets it, and it exists so integration tests can exercise the real
// dispatch without weakening the TLS requirement for operators. It is a runtime
// field rather than an environment variable so it cannot be flipped in production
// by accident.
func (r *Runtime) vaultClient(config vaultdyn.Config, httpClient *http.Client) (*vaultdyn.Client, error) {
	if r.leaseTestBackend {
		return vaultdyn.NewUnsafeClient(config, httpClient), nil
	}
	return vaultdyn.NewClient(config, httpClient)
}

// upstreamPollerDisabled reports whether immediate revocation is simulated.
func (r *Runtime) validateLeaseConfig(config vaultdyn.Config) error {
	if !r.leaseTestBackend {
		return config.Validate()
	}
	// With a loopback stub the https requirement is the only thing that fails.
	if config.Mount == "" || config.Role == "" || config.Engine == "" {
		return vaultdyn.ErrInvalidConfig
	}
	return nil
}

// issueLease authorizes and issues one dynamic credential.
func (r *Runtime) issueLease(ctx context.Context, peer controlPeer, raw json.RawMessage) (json.RawMessage, protocol.ErrorCode) {
	var q leaseRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(&struct{}{}) != io.EOF ||
		q.ProviderID == "" || len(q.ProviderID) > 128 ||
		(q.Action != "" && q.Action != string(resource.VaultLeaseIssue)) {
		return nil, protocol.ErrInvalidFrame
	}

	row, err := r.providerCredentialRow(ctx, q.ProviderID)
	if err != nil || row.kind != "vaultdyn" || row.status != "active" {
		return nil, protocol.ErrPermissionDenied
	}
	config := vaultdynConfig(row.config, row.base)
	if err := r.validateLeaseConfig(config); err != nil {
		return nil, protocol.ErrSourceError
	}

	// Authorization first, against the configured role rather than anything the
	// client sent, and before any credential material is read.
	decision, err := r.authorizeRuntime(ctx, authz.Request{
		DeviceID: peer.deviceID, ProviderID: q.ProviderID,
		LeaseRole: config.Role, LeaseAction: string(resource.VaultLeaseIssue),
		CorrelationID: newCorrelationID(),
	})
	if err != nil || !decision.Allowed {
		return nil, protocol.ErrPermissionDenied
	}

	// Use the stricter nonzero provider/authorization limit. Vault engines
	// without a per-call TTL must be configured to issue leases within it.
	if limit := int64(decision.MaxTTLSec); limit > 0 && (config.MaxTTLSec == 0 || limit < config.MaxTTLSec) {
		config.MaxTTLSec = limit
	}
	if q.TaskBound {
		// A task cannot obtain a lease it is not authorized to clean up.
		revocation, revokeErr := r.authorizeRuntime(ctx, authz.Request{
			DeviceID: peer.deviceID, ProviderID: q.ProviderID,
			LeaseRole: config.Role, LeaseAction: string(resource.VaultLeaseRevoke),
			CorrelationID: newCorrelationID(),
		})
		if revokeErr != nil || !revocation.Allowed {
			return nil, protocol.ErrPermissionDenied
		}
	}

	vaultToken, err := r.decryptProvider(ctx, q.ProviderID, row)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	defer clear(vaultToken)

	client, err := r.vaultClient(config, nil)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	credential, err := client.Issue(ctx, string(vaultToken))
	if err != nil {
		if credential.LeaseID != "" {
			r.cleanupRejectedLease(ctx, peer.deviceID, q.ProviderID, decision.Resource, credential, client, string(vaultToken))
		}
		if errors.Is(err, vaultdyn.ErrLeaseDenied) {
			return nil, protocol.ErrPermissionDenied
		}
		return nil, protocol.ErrSourceError
	}

	// Re-evaluate the mutable authority inside the same transaction as the
	// active row. A revoke can either win before this write or find the row
	// afterwards; a stale pre-upstream allow must never become an active lease.
	credentialID, persistErr := r.persistLeaseState(ctx, peer.deviceID, q.ProviderID, decision.Resource, credential, false, func(tx *sql.Tx) bool {
		source := tokenTxSource{tx}
		var base, cfg string
		if err := tx.QueryRowContext(ctx, "SELECT base_url,config_json FROM providers WHERE id=?", q.ProviderID).Scan(&base, &cfg); err != nil || base != row.base || cfg != row.rawConfig {
			return false
		}
		engine := authz.NewEngine(source, source, source, source)
		d := engine.Evaluate(ctx, authz.Request{DeviceID: peer.deviceID, ProviderID: q.ProviderID, LeaseRole: config.Role, LeaseAction: string(resource.VaultLeaseIssue)})
		if !d.Allowed || d.RouteMode != "vault_lease" || d.Resource != decision.Resource || !credential.ExpiresAt.After(time.Now()) {
			return false
		}
		if d.MaxTTLSec > 0 && credential.ExpiresAt.Sub(time.Now()) > time.Duration(d.MaxTTLSec)*time.Second {
			return false
		}
		if q.TaskBound {
			revocation := engine.Evaluate(ctx, authz.Request{DeviceID: peer.deviceID, ProviderID: q.ProviderID, LeaseRole: config.Role, LeaseAction: string(resource.VaultLeaseRevoke)})
			if !revocation.Allowed || revocation.RouteMode != "vault_lease" {
				return false
			}
		}
		return true
	})
	if persistErr != nil {
		r.cleanupRejectedLease(ctx, peer.deviceID, q.ProviderID, decision.Resource, credential, client, string(vaultToken))
		if errors.Is(persistErr, errLeaseAuthorizationChanged) {
			return nil, protocol.ErrPermissionDenied
		}
		r.logLeasePersistFailure(persistErr)
		return nil, protocol.ErrSourceError
	}

	receipt, err := json.Marshal(struct {
		CredentialID string `json:"credential_id"`
		Engine       string `json:"engine"`
		Username     string `json:"username,omitempty"`
		Password     string `json:"password,omitempty"`
		Token        string `json:"token,omitempty"`
		ExpiresAt    int64  `json:"expires_at"`
		Revocable    bool   `json:"revocable"`
	}{
		CredentialID: credentialID, Engine: credential.Engine,
		Username: credential.Username, Password: credential.Password,
		Token: credential.Token, ExpiresAt: credential.ExpiresAt.Unix(),
		Revocable: credential.Revocable,
	})
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	// The receipt carries no lease handle: revocation is the server's job, and the
	// handle is itself a credential.
	return receipt, ""
}

// revokeLease revokes a lease this device owns.
func (r *Runtime) revokeLease(ctx context.Context, peer controlPeer, raw json.RawMessage) (json.RawMessage, protocol.ErrorCode) {
	var q leaseRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(&struct{}{}) != io.EOF || q.ProviderID == "" || q.CredentialID == "" {
		return nil, protocol.ErrInvalidFrame
	}
	row, err := r.providerCredentialRow(ctx, q.ProviderID)
	if err != nil || row.kind != "vaultdyn" {
		return nil, protocol.ErrPermissionDenied
	}
	config := vaultdynConfig(row.config, row.base)
	if err := r.validateLeaseConfig(config); err != nil {
		return nil, protocol.ErrSourceError
	}

	// Ownership is part of authorization: a device may only revoke its own lease.
	var storedStatus string
	err = r.db.QueryRowContext(ctx, `SELECT status FROM active_credentials WHERE id=? AND device_id=? AND provider_id=? AND credential_type='vault_lease'`,
		q.CredentialID, peer.deviceID, q.ProviderID).Scan(&storedStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, protocol.ErrPermissionDenied
	}
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	if storedStatus == "revoked" {
		return revokedReceipt()
	}

	revokeDecision, err := r.authorizeRuntime(ctx, authz.Request{
		DeviceID: peer.deviceID, ProviderID: q.ProviderID,
		LeaseRole: config.Role, LeaseAction: string(resource.VaultLeaseRevoke),
		CorrelationID: newCorrelationID(),
	})
	if err != nil || !revokeDecision.Allowed {
		return nil, protocol.ErrPermissionDenied
	}

	// Record intent before any network I/O. If the caller disconnects or the
	// process stops during the attempt, startup reconciliation can resume it.
	// Delay the worker briefly so it does not race the normal immediate revoke.
	if _, err := r.db.ExecContext(ctx, `UPDATE active_credentials SET status='revoke_pending',next_retry_at=? WHERE id=? AND status IN ('active','revoke_pending')`, time.Now().Add(time.Minute).Unix(), q.CredentialID); err != nil {
		return nil, protocol.ErrSourceError
	}
	leaseHandle, err := r.revealLeaseHandle(ctx, q.CredentialID)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	defer clear([]byte(leaseHandle))

	vaultToken, err := r.decryptProvider(ctx, q.ProviderID, row)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	defer clear(vaultToken)

	client, err := r.vaultClient(config, nil)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	if revokeErr := client.Revoke(ctx, string(vaultToken), leaseHandle); revokeErr != nil {
		reason := "revoke_failed"
		if errors.Is(revokeErr, vaultdyn.ErrRevokeUncertain) {
			reason = "revoke_uncertain"
		}
		// The row stays revoke_pending so the sweeper retries; success is never
		// reported for an unconfirmed revoke.
		_ = r.markLeasePending(ctx, q.CredentialID, reason)
		return nil, protocol.ErrSourceError
	}
	if err := r.markLeaseRevoked(ctx, q.CredentialID); err != nil {
		return nil, protocol.ErrSourceError
	}
	return revokedReceipt()
}

func revokedReceipt() (json.RawMessage, protocol.ErrorCode) {
	payload, err := json.Marshal(struct {
		Revoked bool `json:"revoked"`
	}{true})
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	return payload, ""
}

// errLeaseNotRevocable rejects a dynamic credential Vault issued without a lease
// handle: the schema requires every vault_lease row to be revocable, so a
// credential that cannot be recalled must not reach a device at all.
var errLeaseNotRevocable = errors.New("runtime: dynamic credential is not revocable")

// logLeasePersistFailure records the cause of a failed lease persist without the
// handle or the credential. A bare SOURCE_ERROR told operators nothing about
// whether the row, the audit trail or the encryption was at fault.
func (r *Runtime) logLeasePersistFailure(err error) {
	if r == nil || err == nil {
		return
	}
	// The message carries no secret: persistLease only returns storage and
	// encryption errors, never the handle itself.
	println("hufu: lease persist failed:", err.Error())
}

// cleanupRejectedLease persists the handle first, independently of the caller,
// and then attempts upstream cleanup even when storage/audit is unavailable.
// Each phase gets its own bounded time budget. Failure leaves a recoverable
// pending row whenever the store is writable.
func (r *Runtime) cleanupRejectedLease(ctx context.Context, deviceID, providerID string, role resource.Resource, credential vaultdyn.Credential, client *vaultdyn.Client, token string) {
	if credential.LeaseID == "" {
		return
	}
	detached := context.WithoutCancel(ctx)
	persistCtx, cancelPersist := context.WithTimeout(detached, 10*time.Second)
	id, persistErr := r.persistLeaseState(persistCtx, deviceID, providerID, role, credential, true)
	cancelPersist()
	revokeCtx, cancelRevoke := context.WithTimeout(detached, 10*time.Second)
	revokeErr := client.Revoke(revokeCtx, token, credential.LeaseID)
	cancelRevoke()
	if persistErr != nil {
		r.logLeasePersistFailure(persistErr)
		if revokeErr != nil {
			r.cfg.Logger.Printf("Vault rejected lease: cleanup unconfirmed and durable recovery unavailable")
		}
		return
	}
	finishCtx, cancelFinish := context.WithTimeout(detached, 5*time.Second)
	defer cancelFinish()
	if revokeErr == nil {
		if err := r.markLeaseRevoked(finishCtx, id); err != nil {
			r.logLeasePersistFailure(err)
		}
	} else {
		if err := r.markLeasePending(finishCtx, id, "rejected_lease_cleanup_pending"); err != nil {
			r.logLeasePersistFailure(err)
		}
	}
}

var errLeaseAuthorizationChanged = errors.New("runtime: lease authorization changed")

// persistLeaseState seals the handle and records the lease; active writes
// require a transaction-local authorization predicate.
func (r *Runtime) persistLeaseState(ctx context.Context, deviceID, providerID string, role resource.Resource, credential vaultdyn.Credential, pending bool, validate ...func(*sql.Tx) bool) (string, error) {
	id := newCorrelationID()
	if credential.LeaseID == "" {
		// The schema requires a vault_lease row to be revocable (CHECK
		// credential_type <> 'vault_lease' OR revoke_supported = 1). A dynamic
		// credential whose lease cannot be recalled must therefore never be handed
		// to a device: its TTL would be the only bound, and the schema deliberately
		// refuses to record that as an acceptable state.
		return "", errLeaseNotRevocable
	}
	envelope, err := r.sealLeaseHandle(ctx, id, credential.LeaseID)
	if err != nil {
		return "", err
	}
	now := time.Now()
	expires := credential.ExpiresAt.Unix()
	if expires < now.Unix() {
		expires = now.Unix()
	}
	status, action, retry := "active", "vault.lease_issued", int64(0)
	if pending {
		status, action, retry = "revoke_pending", "vault.lease_rejected", now.Add(15*time.Second).Unix()
	}
	denied := false
	err = r.auditTransact(ctx, audit.Event{Action: action}, func(tx *sql.Tx) error {
		if !pending && (len(validate) != 1 || !validate[0](tx)) {
			denied = true
			return errLeaseAuthorizationChanged
		}
		_, execErr := tx.ExecContext(ctx, `INSERT INTO active_credentials(id,credential_type,device_id,provider_id,resource,revoke_supported,dek_wrapped,dek_wrapped_nonce,handle_ciphertext,handle_nonce,crypto_version,kek_version,status,issued_at,expires_at,next_retry_at) VALUES(?,'vault_lease',?,?,?,1,?,?,?,?,?,?,?,?,?,?)`,
			id, deviceID, providerID, string(role),
			envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce,
			envelope.CryptoVersion, envelope.KEKVersion, status, now.Unix(), expires, retry)
		return execErr
	})
	if denied {
		return "", errLeaseAuthorizationChanged
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// sealLeaseHandle encrypts the revocation handle under the credential row's AAD.
// The principal is the credential id itself: the handle belongs to that record and
// must not be decryptable under any other row.
func (r *Runtime) sealLeaseHandle(ctx context.Context, id, handle string) (secret.Envelope, error) {
	aad, err := secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(id), secret.PrincipalID(id), "credential", r.cfg.KEKVersion)
	if err != nil {
		return secret.Envelope{}, err
	}
	plaintext := []byte(handle)
	defer clear(plaintext)
	return secret.Encrypt(ctx, r.keys, aad, plaintext)
}

// revealLeaseHandle decrypts a stored handle for a revoke call.
func (r *Runtime) revealLeaseHandle(ctx context.Context, id string) (string, error) {
	var envelope secret.Envelope
	err := r.db.QueryRowContext(ctx, `SELECT handle_ciphertext,handle_nonce,dek_wrapped,dek_wrapped_nonce,kek_version,crypto_version FROM active_credentials WHERE id=?`, id).
		Scan(&envelope.Ciphertext, &envelope.Nonce, &envelope.WrappedDEK, &envelope.WrappedDEKNonce, &envelope.KEKVersion, &envelope.CryptoVersion)
	if err != nil {
		return "", err
	}
	// Use the row's own KEK version so an older lease survives a KEK rotation.
	aad, err := secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(id), secret.PrincipalID(id), "credential", envelope.KEKVersion)
	if err != nil {
		return "", err
	}
	plain, err := secret.Decrypt(ctx, r.keys, aad, envelope)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// auditTransact runs the business write and its audit row in one transaction, so a
// lease is never recorded without its audit trail and vice versa.
func (r *Runtime) auditTransact(ctx context.Context, event audit.Event, business func(*sql.Tx) error) error {
	event.ActorType = "device"
	event.Decision = "INFO"
	_, err := r.writer.Transact(ctx, r.db, event, business)
	return err
}

// markLeasePending schedules a retry after a failed or uncertain revoke.
func (r *Runtime) markLeasePending(ctx context.Context, id, reason string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE active_credentials SET status='revoke_pending', retry_count=retry_count+1, next_retry_at=?, last_error=? WHERE id=? AND status IN ('active','revoke_pending')`,
		time.Now().Add(time.Minute).Unix(), reason, id)
	return err
}

// markLeaseRevoked records a revocation Vault confirmed.
func (r *Runtime) markLeaseRevoked(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE active_credentials SET status='revoked', revoked_at=? WHERE id=?`,
		time.Now().Unix(), id)
	return err
}
