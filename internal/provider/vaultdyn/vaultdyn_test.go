// Dynamic-engine leases are only safe if the revocation handle can be honoured:
// a credential that cannot be revoked is a long-lived credential wearing a short
// TTL. These cases pin that down, plus the rule that a lease longer than the
// server's cap is refused rather than silently shortened.
package vaultdyn_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/provider/vaultdyn"
)

func vaultStub(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "" {
			http.Error(w, "missing token", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

// newTestClient mounts a loopback stub; production requires https, so this uses
// the explicit test constructor and also asserts the guard rejects http.
func newTestClient(t *testing.T, cfg vaultdyn.Config, client *http.Client) *vaultdyn.Client {
	t.Helper()
	if _, err := vaultdyn.NewClient(cfg, client); err == nil {
		t.Fatalf("NewClient accepted a non-TLS Vault address %q", cfg.BaseURL)
	}
	c := vaultdyn.NewUnsafeClient(cfg, client)
	if c == nil {
		t.Fatal("test client is nil")
	}
	return c
}

func TestIssueDatabaseCredential(t *testing.T) {
	server := vaultStub(t, http.StatusOK, `{"lease_id":"database/creds/app/abc","lease_duration":300,"data":{"username":"v-user","password":"v-pass"}}`)
	defer server.Close()

	client := newTestClient(t, vaultdyn.Config{
		BaseURL: server.URL, Mount: "database", Role: "app", Engine: "database", MaxTTLSec: 600,
	}, server.Client())
	credential, err := client.Issue(context.Background(), "vault-token")
	if err != nil {
		t.Fatal(err)
	}
	if credential.Username != "v-user" || credential.Password != "v-pass" {
		t.Fatalf("credential = %+v, want the issued username/password", credential)
	}
	if credential.LeaseID != "database/creds/app/abc" || !credential.Revocable {
		t.Fatalf("lease handle missing, so the credential could not be revoked")
	}
	if credential.ExpiresAt.IsZero() {
		t.Fatalf("lease has no expiry")
	}
}

func TestLeaseBeyondCapIsRefused(t *testing.T) {
	// Vault granted a longer lease than the operator allowed; accepting it would
	// silently widen the exposure window.
	server := vaultStub(t, http.StatusOK, `{"lease_id":"x","lease_duration":7200,"data":{"username":"u","password":"p"}}`)
	defer server.Close()
	client := newTestClient(t, vaultdyn.Config{
		BaseURL: server.URL, Mount: "database", Role: "app", Engine: "database", MaxTTLSec: 600,
	}, server.Client())
	if _, err := client.Issue(context.Background(), "vault-token"); err == nil {
		t.Fatalf("a 7200s lease was accepted under a 600s cap")
	}
}

func TestDeniedLeaseIsReported(t *testing.T) {
	server := vaultStub(t, http.StatusForbidden, `{"errors":["permission denied"]}`)
	defer server.Close()
	client := newTestClient(t, vaultdyn.Config{
		BaseURL: server.URL, Mount: "database", Role: "app", Engine: "database",
	}, server.Client())
	if _, err := client.Issue(context.Background(), "bad-token"); err != vaultdyn.ErrLeaseDenied {
		t.Fatalf("error = %v, want ErrLeaseDenied", err)
	}
}

func TestRevokeSuccessAndAlreadyGone(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusOK, http.StatusNotFound} {
		server := vaultStub(t, status, "")
		client := newTestClient(t, vaultdyn.Config{BaseURL: server.URL, Mount: "database", Role: "app", Engine: "database"}, server.Client())
		if err := client.Revoke(context.Background(), "vault-token", "lease-1"); err != nil {
			server.Close()
			t.Fatalf("revoke with status %d = %v, want success", status, err)
		}
		server.Close()
	}
}

func TestRevokeFailureStaysRetryable(t *testing.T) {
	server := vaultStub(t, http.StatusForbidden, "")
	defer server.Close()
	client := newTestClient(t, vaultdyn.Config{BaseURL: server.URL, Mount: "database", Role: "app", Engine: "database"}, server.Client())
	// A refused revoke must never be reported as revoked; the runtime keeps the
	// row revoke_pending and retries.
	if err := client.Revoke(context.Background(), "vault-token", "lease-1"); err == nil {
		t.Fatalf("a forbidden revoke was treated as success")
	}
}

func TestRevokeTransportFailureIsUncertain(t *testing.T) {
	server := vaultStub(t, http.StatusOK, "")
	url := server.URL
	server.Close() // simulate an unreachable Vault after the client was built
	client := newTestClient(t, vaultdyn.Config{BaseURL: url, Mount: "database", Role: "app", Engine: "database"}, nil)
	if err := client.Revoke(context.Background(), "vault-token", "lease-1"); err != vaultdyn.ErrRevokeUncertain {
		t.Fatalf("error = %v, want ErrRevokeUncertain", err)
	}
}

func TestConfigRejectsInsecureAndIncomplete(t *testing.T) {
	cases := []vaultdyn.Config{
		{BaseURL: "http://vault.example.com", Mount: "database", Role: "app", Engine: "database"},
		{BaseURL: "https://vault.example.com", Mount: "", Role: "app", Engine: "database"},
		{BaseURL: "https://vault.example.com", Mount: "database", Role: "", Engine: "database"},
		{BaseURL: "https://vault.example.com", Mount: "database", Role: "app", Engine: "unknown"},
		{BaseURL: "https://vault.example.com", Mount: "database", Role: "app", Engine: "database", MaxTTLSec: -1},
		{BaseURL: "https://vault.example.com/path", Mount: "database", Role: "app", Engine: "database"},
		{BaseURL: "https://user:pass@vault.example.com", Mount: "database", Role: "app", Engine: "database"},
	}
	for i, cfg := range cases {
		if _, err := vaultdyn.NewClient(cfg, nil); err == nil {
			t.Fatalf("case %d: insecure or incomplete config was accepted", i)
		}
	}
}

func TestErrorTextNeverCarriesSecrets(t *testing.T) {
	server := vaultStub(t, http.StatusInternalServerError, `{"errors":["leaked=secret-value"]}`)
	defer server.Close()
	client := newTestClient(t, vaultdyn.Config{BaseURL: server.URL, Mount: "database", Role: "app", Engine: "database"}, server.Client())
	_, err := client.Issue(context.Background(), "vault-token-secret")
	if err == nil {
		t.Fatal("expected issuance failure")
	}
	for _, secret := range []string{"secret-value", "vault-token-secret"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked %q: %v", secret, err)
		}
	}
}
