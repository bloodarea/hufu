// Vault cleanup uses durable pending rows; a process restart needs no in-memory wakeup.
package runtime

import (
	"context"
	"time"
)

func (r *Runtime) runVaultRecovery(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := r.recoverVaultBatch(ctx); err != nil && ctx.Err() == nil {
			r.cfg.Logger.Printf("Vault cleanup scan could not finish; will retry")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Runtime) recoverVaultBatch(ctx context.Context) error {
	now := time.Now().Unix()
	// A client might vanish without sending its revoke request. At the
	// authoritative upstream deadline, make one durable cleanup entry even
	// if the previously active lease has not been explicitly revoked.
	if _, err := r.db.ExecContext(ctx, `UPDATE active_credentials SET status='revoke_pending',next_retry_at=?,last_error='lease_expiry_cleanup' WHERE id IN (SELECT id FROM active_credentials WHERE credential_type='vault_lease' AND status='active' AND expires_at <= ? ORDER BY expires_at,id LIMIT 32)`, now, now); err != nil {
		return err
	}
	// Collect and close the cursor before decrypting or contacting Vault: these
	// steps may themselves need a connection from the same SQLite pool.
	rows, err := r.db.QueryContext(ctx, `SELECT id,provider_id FROM active_credentials WHERE credential_type='vault_lease' AND status='revoke_pending' AND next_retry_at<=? ORDER BY next_retry_at,id LIMIT 32`, time.Now().Unix())
	if err != nil {
		return err
	}
	type item struct{ id, provider string }
	var batch []item
	for rows.Next() {
		var i item
		if err := rows.Scan(&i.id, &i.provider); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, i)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, i := range batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := r.recoverVaultLease(attempt, i.id, i.provider)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err = r.markLeasePending(ctx, i.id, "recovery_failed"); err != nil {
				return err
			}
		} else if err = r.markLeaseRevoked(ctx, i.id); err != nil {
			return err
		}
	}
	return nil
}
func (r *Runtime) recoverVaultLease(ctx context.Context, id, provider string) error {
	row, err := r.providerCredentialRow(ctx, provider)
	if err != nil || row.kind != "vaultdyn" {
		return errProviderCredential
	}
	config := vaultdynConfig(row.config, row.base)
	if err := r.validateLeaseConfig(config); err != nil {
		return err
	}
	client, err := r.vaultClient(config, nil)
	if err != nil {
		return err
	}
	handle, err := r.revealLeaseHandle(ctx, id)
	if err != nil {
		return err
	}
	token, err := r.decryptProvider(ctx, provider, row)
	if err != nil {
		return err
	}
	defer clear(token)
	return client.Revoke(ctx, string(token), handle)
}
