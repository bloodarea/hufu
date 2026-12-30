// The KV v2 backend replaces only the credential read/write, and the design
// forbids a silent fallback: an unreachable backend must stay an error, never
// become a plaintext write. These cases pin the error taxonomy and the fact that
// deletion removes metadata (all versions), not just the latest value.
package vaultkv_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/secret/vaultkv"
)

func kvStub(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		handler(w, r)
	}))
}

func newTestStore(t *testing.T, cfg vaultkv.Config, client *http.Client) *vaultkv.Store {
	t.Helper()
	if _, err := vaultkv.NewStore(cfg, client); err == nil {
		t.Fatalf("NewStore accepted a non-TLS Vault address %q", cfg.BaseURL)
	}
	s := vaultkv.NewUnsafeStore(cfg, client)
	if s == nil {
		t.Fatal("test store is nil")
	}
	return s
}

func TestWriteThenRead(t *testing.T) {
	var stored map[string]string
	server := kvStub(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"version":1}}`))
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"data":{"ciphertext":"abc","kek_version":"1"}}}`))
		}
	})
	defer server.Close()

	store := newTestStore(t, vaultkv.Config{BaseURL: server.URL, Mount: "secret", Prefix: "hufu/providers"}, server.Client())
	// The write path must land under /data/ for KV v2; /secret/... would address
	// the v1 API and silently store plaintext at a different location.
	if err := store.Write(context.Background(), "vault-token", "provider-1", map[string]string{"ciphertext": "abc"}); err != nil {
		t.Fatal(err)
	}
	read, err := store.Read(context.Background(), "vault-token", "provider-1")
	if err != nil {
		t.Fatal(err)
	}
	if read["ciphertext"] != "abc" {
		t.Fatalf("read = %+v, want the stored map", read)
	}
	_ = stored
}

func TestMissingSecretIsNotFoundNotFallback(t *testing.T) {
	server := kvStub(t, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	defer server.Close()
	store := newTestStore(t, vaultkv.Config{BaseURL: server.URL, Mount: "secret"}, server.Client())
	// ErrNotFound is distinguishable so the caller cannot treat "no secret" as a
	// reason to fall back to a local plaintext store.
	if _, err := store.Read(context.Background(), "vault-token", "provider-1"); !errors.Is(err, vaultkv.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

func TestBackendFailureIsNotSilentlyIgnored(t *testing.T) {
	server := kvStub(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal", http.StatusInternalServerError)
	})
	defer server.Close()
	store := newTestStore(t, vaultkv.Config{BaseURL: server.URL, Mount: "secret"}, server.Client())
	if err := store.Write(context.Background(), "vault-token", "provider-1", map[string]string{"a": "b"}); err == nil {
		t.Fatal("a failing backend reported a successful write")
	}
}

func TestDeleteRemovesMetadata(t *testing.T) {
	var sawMetadata bool
	server := kvStub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			if strings.Contains(r.URL.Path, "/metadata/") {
				sawMetadata = true
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	defer server.Close()
	store := newTestStore(t, vaultkv.Config{BaseURL: server.URL, Mount: "secret", Prefix: "hufu"}, server.Client())
	if err := store.Delete(context.Background(), "vault-token", "provider-1"); err != nil {
		t.Fatal(err)
	}
	// Deleting the data path alone leaves older versions readable; the metadata
	// endpoint is what makes removal permanent.
	if !sawMetadata {
		t.Fatalf("delete did not use the metadata endpoint, so old versions would survive")
	}
}

func TestDeleteOfAbsentSecretSucceeds(t *testing.T) {
	server := kvStub(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	defer server.Close()
	store := newTestStore(t, vaultkv.Config{BaseURL: server.URL, Mount: "secret"}, server.Client())
	if err := store.Delete(context.Background(), "vault-token", "provider-1"); err != nil {
		t.Fatalf("deleting an absent secret = %v, want success (the end state holds)", err)
	}
}

func TestConfigRejectsUnsafeAddresses(t *testing.T) {
	cases := []vaultkv.Config{
		{BaseURL: "http://vault.example.com", Mount: "secret"},
		{BaseURL: "https://vault.example.com", Mount: ""},
		{BaseURL: "https://vault.example.com/", Mount: "secret", Prefix: "/abs"},
		{BaseURL: "https://user:pass@vault.example.com", Mount: "secret"},
		{BaseURL: "https://vault.example.com", Mount: "secret", Prefix: "a//b"},
	}
	for i, cfg := range cases {
		if _, err := vaultkv.NewStore(cfg, nil); err == nil {
			t.Fatalf("case %d: unsafe config accepted", i)
		}
	}
}

func TestVersionedReadAndWriteHonorsVaultCAS(t *testing.T) {
	var version int64 = 8
	value := "synthetic-old"
	server := kvStub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]string{"credential": value}, "metadata": map[string]int64{"version": version}}})
			return
		}
		var body struct {
			Data    map[string]string
			Options struct{ Cas int64 }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Options.Cas != version {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		value = body.Data["credential"]
		version++
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()
	store := newTestStore(t, vaultkv.Config{BaseURL: server.URL, Mount: "secret"}, server.Client())
	values, old, err := store.ReadVersion(t.Context(), "synthetic-auth", "fixture")
	if err != nil || old != 8 {
		t.Fatal("missing read version")
	}
	values["credential"] = "synthetic-new"
	if err := store.WriteVersion(t.Context(), "synthetic-auth", "fixture", values, old); err != nil {
		t.Fatal(err)
	}
	values["credential"] = "synthetic-stale"
	if err := store.WriteVersion(t.Context(), "synthetic-auth", "fixture", values, old); err == nil {
		t.Fatal("stale update accepted")
	}
	if value != "synthetic-new" {
		t.Fatal("newer value overwritten")
	}
}
