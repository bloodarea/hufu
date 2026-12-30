// A dynamic-engine lease is only acceptable if the server can reclaim it. These
// integration tests drive the real control-plane dispatch against a stub Vault and
// assert the lifecycle: the handle is stored encrypted before the credential is
// returned, a failed revoke stays retryable, and the credential itself never
// carries the revocation handle.
package runtime

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/provider/vaultdyn"
	"github.com/bloodarea/hufu/internal/resource"
)

type vaultLeaseFixture struct {
	r                   *Runtime
	token               string
	hits                atomic.Int64
	revokes             atomic.Int64
	revokeStatus        int
	revokeBody          string
	leaseID             string
	ttl                 int64
	beforeIssueResponse func()
}

func newVaultLeaseFixture(t *testing.T) *vaultLeaseFixture {
	t.Helper()
	f := &vaultLeaseFixture{
		r: verificationRuntime(t, false), token: credentialTestValue(t),
		leaseID: "database/creds/app/lease-1", ttl: 300, revokeStatus: http.StatusNoContent,
	}
	credentialTestDevice(t, f.r)
	// The stub is plain HTTP; production keeps requiring TLS, so this flag is set
	// only by tests and never by configuration.
	f.r.leaseTestBackend = true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		f.hits.Add(1)
		switch {
		case strings.Contains(req.URL.Path, "/sys/leases/revoke"):
			f.revokes.Add(1)
			w.WriteHeader(f.revokeStatus)
			_, _ = w.Write([]byte(f.revokeBody))
		case req.Method == http.MethodGet && req.URL.Path == "/v1/database/creds/app":
			if req.Header.Get("X-Vault-Token") == "" {
				http.Error(w, "missing token", http.StatusForbidden)
				return
			}
			if f.beforeIssueResponse != nil {
				f.beforeIssueResponse()
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease_id": f.leaseID, "lease_duration": f.ttl,
				"data": map[string]any{"username": "leased-user", "password": "leased-pass"},
			})
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(server.Close)

	config, _ := json.Marshal(providerRuntimeConfig{Mount: "database", Role: "app", Engine: "database", MaxTTLSec: 900})
	credentialTestProvider(t, f.r, "vault", "vaultdyn", server.URL, string(config))
	credentialTestPolicy(t, f.r, "vault", "app", `["vault:lease_issue","vault:lease_revoke"]`, "vault_lease")
	if _, err := f.r.db.Exec(`UPDATE policies SET max_ttl_sec=900 WHERE provider_id='vault'`); err != nil {
		t.Fatal(err)
	}
	setProviderTestCredential(t, f.r, "vault", f.token)
	return f
}

func (f *vaultLeaseFixture) call(t *testing.T, method string, payload any) protocol.ControlFrame {
	t.Helper()
	raw, _ := json.Marshal(payload)
	return f.r.dispatchControl(t.Context(), controlPeer{deviceID: "credential-device"}, protocol.ControlFrame{ID: "lease-test", Method: method, Payload: raw})
}

func TestIssueLeaseReturnsCredentialWithoutHandle(t *testing.T) {
	f := newVaultLeaseFixture(t)
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	if frame.Error != "" {
		t.Fatalf("IssueLease error = %v", frame.Error)
	}
	var receipt struct {
		CredentialID string `json:"credential_id"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		Revocable    bool   `json:"revocable"`
	}
	if err := json.Unmarshal(frame.Payload, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Username != "leased-user" || receipt.Password != "leased-pass" {
		t.Fatalf("receipt = %+v, want the issued credential", receipt)
	}
	// The revocation handle must never reach the device: it is itself a credential.
	if strings.Contains(string(frame.Payload), f.leaseID) {
		t.Fatalf("the lease handle was returned to the device")
	}
	if !receipt.Revocable {
		t.Fatalf("receipt says the lease is not revocable although Vault returned a handle")
	}

	// The handle must already be stored, encrypted, before the credential is used.
	var ciphertext []byte
	var status, revokeSupported string
	if err := f.r.db.QueryRow(`SELECT handle_ciphertext,status,revoke_supported FROM active_credentials WHERE id=?`, receipt.CredentialID).
		Scan(&ciphertext, &status, &revokeSupported); err != nil {
		t.Fatalf("lease row missing: %v", err)
	}
	if len(ciphertext) == 0 || strings.Contains(string(ciphertext), f.leaseID) {
		t.Fatalf("handle was not stored as ciphertext")
	}
	if status != "active" || revokeSupported != "1" {
		t.Fatalf("lease status=%s revoke_supported=%s, want active/1", status, revokeSupported)
	}
}

func TestIssueLeaseWithoutGrantIsDenied(t *testing.T) {
	f := newVaultLeaseFixture(t)
	if _, err := f.r.db.Exec(`UPDATE policies SET actions_json='["vault:lease_issue"]', enabled=0`); err != nil {
		t.Fatal(err)
	}
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	if frame.Error == "" {
		t.Fatalf("a disabled policy still issued a lease")
	}
	if f.hits.Load() != 0 {
		t.Fatalf("Vault was contacted without an authorization")
	}
}

func TestRevokeLeaseMarksRevoked(t *testing.T) {
	f := newVaultLeaseFixture(t)
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	var receipt struct {
		CredentialID string `json:"credential_id"`
	}
	_ = json.Unmarshal(frame.Payload, &receipt)
	revoke := f.call(t, "RevokeLease", leaseRequest{ProviderID: "vault", CredentialID: receipt.CredentialID})
	if revoke.Error != "" {
		t.Fatalf("RevokeLease error = %v", revoke.Error)
	}
	var status string
	if err := f.r.db.QueryRow(`SELECT status FROM active_credentials WHERE id=?`, receipt.CredentialID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" {
		t.Fatalf("status=%s, want revoked only after Vault confirmed", status)
	}
	if f.revokes.Load() == 0 {
		t.Fatalf("Vault was never asked to revoke")
	}
}

func TestRevokeFailureStaysPending(t *testing.T) {
	f := newVaultLeaseFixture(t)
	f.revokeStatus = http.StatusInternalServerError
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	var receipt struct {
		CredentialID string `json:"credential_id"`
	}
	_ = json.Unmarshal(frame.Payload, &receipt)
	revoke := f.call(t, "RevokeLease", leaseRequest{ProviderID: "vault", CredentialID: receipt.CredentialID})
	if revoke.Error == "" {
		t.Fatalf("an unconfirmed revoke was reported as success")
	}
	var status string
	var retries int
	var nextRetry int64
	if err := f.r.db.QueryRow(`SELECT status,retry_count,next_retry_at FROM active_credentials WHERE id=?`, receipt.CredentialID).
		Scan(&status, &retries, &nextRetry); err != nil {
		t.Fatal(err)
	}
	if status != "revoke_pending" || retries == 0 || nextRetry == 0 {
		t.Fatalf("status=%s retries=%d next=%d, want revoke_pending with a scheduled retry", status, retries, nextRetry)
	}
}

func TestRevokeOfAnotherDevicesLeaseIsDenied(t *testing.T) {
	f := newVaultLeaseFixture(t)
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	var receipt struct {
		CredentialID string `json:"credential_id"`
	}
	_ = json.Unmarshal(frame.Payload, &receipt)

	other := f.r.dispatchControl(t.Context(), controlPeer{deviceID: "other-device"}, protocol.ControlFrame{
		ID: "lease-test", Method: "RevokeLease",
		Payload: mustJSON(t, leaseRequest{ProviderID: "vault", CredentialID: receipt.CredentialID}),
	})
	if other.Error == "" {
		t.Fatalf("a different device revoked somebody else's lease")
	}
	if f.revokes.Load() != 0 {
		t.Fatalf("Vault was contacted for an unauthorized revoke")
	}
}

func TestLeaseBeyondCapIsRefused(t *testing.T) {
	for _, match := range []struct {
		code int
		want string
	}{
		{http.StatusNoContent, "revoked"}, {http.StatusInternalServerError, "revoke_pending"},
	} {
		t.Run(match.want, func(t *testing.T) {
			f := newVaultLeaseFixture(t)
			f.ttl = 7200 // Vault grants more than the configured 900s cap
			f.revokeStatus = match.code
			frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
			if frame.Error == "" || strings.Contains(string(frame.Payload), f.leaseID) || strings.Contains(string(frame.Payload), "leased-pass") {
				t.Fatal("a rejected Vault lease or its secrets reached the device")
			}
			var status string
			var handle []byte
			if err := f.r.db.QueryRow(`SELECT status,handle_ciphertext FROM active_credentials`).Scan(&status, &handle); err != nil {
				t.Fatal(err)
			}
			if f.revokes.Load() != 1 || status != match.want || len(handle) == 0 || strings.Contains(string(handle), f.leaseID) {
				t.Fatalf("rejected lease cleanup not safely tracked: status=%s", status)
			}
		})
	}
}

func TestUnrevocableLeaseIsRefusedNotRecorded(t *testing.T) {
	f := newVaultLeaseFixture(t)
	f.leaseID = "" // Vault returned no handle, so nothing could recall this credential
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	// The schema requires every vault_lease row to be revocable, so a credential
	// that cannot be recalled must never reach a device. Reporting it as a failure
	// is the only honest outcome: the alternative would be an unbounded credential
	// the operator cannot withdraw.
	if frame.Error == "" {
		var status string
		_ = f.r.db.QueryRow(`SELECT status FROM active_credentials`).Scan(&status)
		t.Fatalf("an unrevocable dynamic credential was issued (status=%s)", status)
	}
	var count int
	if err := f.r.db.QueryRow(`SELECT count(*) FROM active_credentials`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("a refused lease left %d credential row(s) behind", count)
	}
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var _ = sql.ErrNoRows
var _ = resource.VaultLeaseIssue
var _ = vaultdyn.ErrLeaseDenied

func TestVaultSSHProviderConfigRequiresFixedLiteralAddress(t *testing.T) {
	const base = "https://vault.example.test"
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"mount":"ssh","role":"app","engine":"ssh","ssh_target_ip":"192.0.2.7"}`, true},
		{`{"mount":"ssh","role":"app","engine":"ssh","ssh_target_ip":"2001:db8::7"}`, true},
		{`{"mount":"ssh","role":"app","engine":"ssh"}`, false},
		{`{"mount":"ssh","role":"app","engine":"ssh","ssh_target_ip":"host.example.test"}`, false},
		{`{"mount":"ssh","role":"app","engine":"ssh","ssh_target_ip":"fe80::1%eth0"}`, false},
		{`{"mount":"ssh","role":"app","engine":"ssh","ssh_target_ip":"127.0.0.1"}`, false},
		{`{"mount":"ssh","role":"app","engine":"ssh","ssh_target_ip":"192.0.2.7:22"}`, false},
		{`{"mount":"database","role":"app","engine":"database","ssh_target_ip":"192.0.2.7"}`, false},
	} {
		if _, ok := parseAdminProviderConfig("vaultdyn", base, json.RawMessage(tc.raw)); ok != tc.want {
			t.Errorf("accepted = %v, want %v for %s", ok, tc.want, tc.raw)
		}
	}
}

func TestVaultPolicyTTLIsEnforcedBeforeCredentialRelease(t *testing.T) {
	f := newVaultLeaseFixture(t)
	if _, err := f.r.db.Exec(`UPDATE policies SET max_ttl_sec=45 WHERE provider_id='vault'`); err != nil {
		t.Fatal(err)
	}
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	if frame.Error == "" || f.revokes.Load() != 1 {
		t.Fatal("issued lease exceeded the resource policy TTL or was left alive")
	}
}

func TestExpiredVaultLeaseQueuedWithoutClientRevoke(t *testing.T) {
	f := newVaultLeaseFixture(t)
	frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
	if frame.Error != "" {
		t.Fatal("could not issue fixture lease")
	}
	if _, err := f.r.db.Exec(`UPDATE active_credentials SET issued_at=0,expires_at=1 WHERE provider_id='vault'`); err != nil {
		t.Fatal(err)
	}
	if err := f.r.recoverVaultBatch(t.Context()); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := f.r.db.QueryRow(`SELECT status FROM active_credentials WHERE provider_id='vault'`).Scan(&status); err != nil || status != "revoked" || f.revokes.Load() != 1 {
		t.Fatalf("expired lease cleanup: %s %v", status, err)
	}
}

func TestVaultLeaseRechecksFinalAuthorityBeforeRelease(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"device revoked", "UPDATE devices SET status='revoked' WHERE id='credential-device'"},
		{"policy disabled", "UPDATE policies SET enabled=0 WHERE provider_id='vault'"},
		{"ttl shortened", "UPDATE policies SET max_ttl_sec=60 WHERE provider_id='vault'"},
		{"kill switch", "INSERT INTO meta_config(key,value,updated_at) VALUES('global_kill_switch','1',0) ON CONFLICT(key) DO UPDATE SET value=excluded.value"},
		{"invalid kill switch", "INSERT INTO meta_config(key,value,updated_at) VALUES('global_kill_switch','invalid',0) ON CONFLICT(key) DO UPDATE SET value=excluded.value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVaultLeaseFixture(t)
			f.revokeStatus = http.StatusServiceUnavailable
			f.beforeIssueResponse = func() {
				if _, err := f.r.db.Exec(tc.change); err != nil {
					t.Error(err)
				}
			}
			frame := f.call(t, "IssueLease", leaseRequest{ProviderID: "vault"})
			if frame.Error != protocol.ErrPermissionDenied || len(frame.Payload) != 0 || f.revokes.Load() != 1 {
				t.Fatalf("stale lease returned or cleanup missing: %s", frame.Error)
			}
			var status string
			if err := f.r.db.QueryRow("SELECT status FROM active_credentials WHERE credential_type='vault_lease'").Scan(&status); err != nil || status != "revoke_pending" {
				t.Fatalf("cleanup handle missing: %s %v", status, err)
			}
		})
	}
}

func TestRejectedLeaseCleanupSurvivesCallerCancellation(t *testing.T) {
	f := newVaultLeaseFixture(t)
	f.revokeStatus = http.StatusServiceUnavailable
	row, err := f.r.providerCredentialRow(t.Context(), "vault")
	if err != nil {
		t.Fatal(err)
	}
	client, err := f.r.vaultClient(vaultdynConfig(row.config, row.base), nil)
	if err != nil {
		t.Fatal(err)
	}
	caller, cancel := context.WithCancel(t.Context())
	cancel()
	f.r.cleanupRejectedLease(caller, "credential-device", "vault", resource.Resource("app"), vaultdyn.Credential{
		Engine: "database", LeaseID: f.leaseID, Revocable: true, ExpiresAt: time.Now().Add(time.Minute),
	}, client, f.token)
	var status string
	var encrypted []byte
	if err := f.r.db.QueryRow("SELECT status,handle_ciphertext FROM active_credentials WHERE credential_type='vault_lease'").Scan(&status, &encrypted); err != nil || status != "revoke_pending" || len(encrypted) == 0 || f.revokes.Load() != 1 {
		t.Fatalf("cleanup not durable or revoke not attempted: %s, %v", status, err)
	}
}
