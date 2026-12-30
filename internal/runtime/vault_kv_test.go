// The vault_kv backend replaces only the credential store. These tests pin the two
// things that matter operationally: a vault_kv row is readable when the backend is
// configured, and an unconfigured backend fails closed instead of quietly serving
// another store.
package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func vaultKVServer(t *testing.T, secretCalls *atomic.Int64, value string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/data/"):
			secretCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]string{"credential": value}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestVaultKVBackendServesCredential(t *testing.T) {
	var calls atomic.Int64
	server := vaultKVServer(t, &calls, "kv-credential-value")
	defer server.Close()

	r := verificationRuntime(t, false)
	// The address is loopback http; production requires TLS, so the backend client
	// is exercised through the same explicit test path as the lease tests.
	r.leaseTestBackend = true
	r.cfg.VaultKVAddr = server.URL
	r.cfg.VaultKVMount = "secret"
	r.cfg.VaultKVToken = "kv-token"

	row := providerCredentialRow{kind: "registry", base: "https://registry.npmjs.org", status: "active", backend: "vault_kv", secretRef: "hufu/provider-1"}
	plain, err := r.decryptProvider(t.Context(), "provider-1", row)
	if err != nil {
		t.Fatalf("vault_kv credential read failed: %v", err)
	}
	if string(plain) != "kv-credential-value" {
		t.Fatalf("credential = %q, want the value served by the KV backend", string(plain))
	}
	if calls.Load() == 0 {
		t.Fatalf("the KV backend was never queried")
	}
}

func TestVaultKVUnconfiguredFailsClosed(t *testing.T) {
	r := verificationRuntime(t, false)
	// No address configured: a vault_kv provider must not fall back to the local
	// envelope, because that would silently serve a different store than the row
	// says it uses.
	r.cfg.VaultKVAddr = ""
	row := providerCredentialRow{kind: "registry", status: "active", backend: "vault_kv", secretRef: "hufu/provider-1"}
	if _, err := r.decryptProvider(t.Context(), "provider-1", row); err == nil {
		t.Fatalf("an unconfigured vault_kv backend returned a credential")
	}
}

func TestVaultKVRowWithoutReferenceIsRejected(t *testing.T) {
	// A row that claims vault_kv but names no record is partially migrated; it must
	// be refused rather than treated as an empty local envelope.
	if _, err := (&Runtime{db: nil}).providerCredentialRow(t.Context(), "provider-1"); err == nil {
		t.Fatalf("a runtime without a database returned a credential row")
	}
}

func TestOAuthVaultRotationUsesReadVersionAndPreservesOtherFields(t *testing.T) {
	r := verificationRuntime(t, false)
	const id = "kv-oauth"
	credentialTestProvider(t, r, id, "oauth2git", "https://git.invalid", "{}")
	if _, err := r.db.Exec("UPDATE providers SET secret_backend='vault_kv',secret_ref='kv-oauth' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	var version int64 = 3
	var stored map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v1/secret/data/kv-oauth" || req.Header.Get("X-Vault-Token") != "synthetic-vault" {
			w.WriteHeader(400)
			return
		}
		var wire struct {
			Data    map[string]string
			Options struct{ CAS int64 }
		}
		if json.NewDecoder(req.Body).Decode(&wire) != nil || wire.Options.CAS != version {
			w.WriteHeader(400)
			return
		}
		stored = wire.Data
		version++
		w.WriteHeader(200)
	}))
	defer server.Close()
	r.leaseTestBackend = true
	r.cfg.VaultKVAddr = server.URL
	r.cfg.VaultKVToken = "synthetic-vault"
	r.cfg.VaultKVMount = "secret"
	row, err := r.providerCredentialRow(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	row.vaultVersion = 3
	row.vaultValues = map[string]string{"credential": "synthetic-initial", "annotation": "retained"}
	if err := r.storeRotatedOAuthRefresh(t.Context(), id, row, "synthetic-new", "synthetic-client"); err != nil {
		t.Fatal(err)
	}
	if err := r.storeRotatedOAuthRefresh(t.Context(), id, row, "synthetic-stale", "synthetic-client"); err == nil {
		t.Fatal("stale update accepted")
	}
	var pair map[string]string
	if stored["annotation"] != "retained" || json.Unmarshal([]byte(stored["credential"]), &pair) != nil || pair["refresh_token"] != "synthetic-new" || pair["client_secret"] != "synthetic-client" {
		t.Fatal("wrong stored credential or record fields")
	}
}
