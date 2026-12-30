// Vault lease recovery tests cover due-row processing and database reopen.
package runtime

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestVaultRecoveryProcessesOnlyDuePendingRows(t *testing.T) {
	f := newVaultLeaseFixture(t)
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	var receipt struct {
		ID string `json:"credential_id"`
	}
	if frame.Error != "" || json.Unmarshal(frame.Payload, &receipt) != nil || receipt.ID == "" {
		t.Fatal("issue failed")
	}
	run := func() {
		t.Helper()
		if err := f.r.recoverVaultBatch(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	due := func() {
		t.Helper()
		if _, err := f.r.db.Exec("UPDATE active_credentials SET status='revoke_pending', next_retry_at=0 WHERE id=?", receipt.ID); err != nil {
			t.Fatal(err)
		}
	}
	status := func() string {
		t.Helper()
		var s string
		if err := f.r.db.QueryRow("SELECT status FROM active_credentials WHERE id=?", receipt.ID).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	run()
	if f.revokes.Load() != 0 {
		t.Fatal("active lease revoked")
	}
	due()
	f.revokeStatus = http.StatusServiceUnavailable
	run()
	if status() != "revoke_pending" || f.revokes.Load() != 1 {
		t.Fatal("failed revoke not queued")
	}
	run()
	if f.revokes.Load() != 1 {
		t.Fatal("retried before scheduled time")
	}
	due()
	f.revokeStatus = http.StatusNoContent
	run()
	run()
	if status() != "revoked" || f.revokes.Load() != 2 {
		t.Fatal("due lease not reclaimed exactly once on success")
	}
}

func TestVaultRecoveryAfterDatabaseReopen(t *testing.T) {
	f := newVaultLeaseFixture(t)
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	var receipt struct {
		ID string `json:"credential_id"`
	}
	if frame.Error != "" || json.Unmarshal(frame.Payload, &receipt) != nil || receipt.ID == "" {
		t.Fatal("issue failed")
	}
	if _, err := f.r.db.Exec("UPDATE active_credentials SET status='revoke_pending',next_retry_at=0 WHERE id=?", receipt.ID); err != nil {
		t.Fatal(err)
	}
	cfg := f.r.cfg
	// Open constructs a worker bound to each fresh database handle.
	cfg.CredentialWorker = nil
	if err := f.r.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	restarted.leaseTestBackend = true
	t.Cleanup(func() {
		if err := restarted.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var state string
		if err := restarted.db.QueryRow("SELECT status FROM active_credentials WHERE id=?", receipt.ID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "revoked" && f.revokes.Load() == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("startup did not reclaim persisted Vault lease")
}
