// Vault task lease tests verify revoke-before-contact ordering.
package runtime

import (
	"testing"

	"github.com/bloodarea/hufu/internal/protocol"
)

func TestTaskLeaseRequiresRevokeBeforeVaultContact(t *testing.T) {
	f := newVaultLeaseFixture(t)
	if _, err := f.r.db.Exec(`UPDATE policies SET actions_json='["vault:lease_issue"]'`); err != nil {
		t.Fatal(err)
	}
	denied := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault", TaskBound: true})
	if denied.Error != protocol.ErrPermissionDenied || f.hits.Load() != 0 {
		t.Fatal("task-bound issue contacted Vault without revoke grant")
	}
	// The explicit file-based manual workflow retains its independent issue grant.
	permitted := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	if permitted.Error != "" || f.hits.Load() != 1 {
		t.Fatal("manual issue changed unexpectedly")
	}
}
