// Engine-specific lease response and revoke coverage against local HTTPS only.
package vaultdyn

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestLeaseEngineMatrixHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name, engine, route       string
		data                      map[string]any
		username, password, token string
	}{
		{"database", "database", "creds", map[string]any{"username": "local-user", "password": "local-password"}, "local-user", "local-password", ""},
		{"aws-flat", "aws", "sts", map[string]any{"access_key": "local-access", "secret_key": "local-secret", "security_token": "local-session"}, "", "", "{\"access_key\":\"local-access\",\"secret_key\":\"local-secret\",\"security_token\":\"local-session\"}"},
		{"aws-wrapped", "aws", "sts", map[string]any{"credential": map[string]any{"access_key": "local-access", "secret_key": "local-secret", "session_token": "local-session"}}, "", "", "{\"access_key\":\"local-access\",\"secret_key\":\"local-secret\",\"security_token\":\"local-session\"}"},
		{"ssh", "ssh", "creds", map[string]any{"username": "local-user", "key": "local-ssh-otp"}, "local-user", "", "local-ssh-otp"},
		{"generic-user-password", "generic", "creds", map[string]any{"data": map[string]any{"username": "local-user", "password": "local-password"}}, "local-user", "local-password", ""},
		{"generic-token", "generic", "creds", map[string]any{"opaque": "local-token"}, "", "", "{\"opaque\":\"local-token\"}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var issues, revokes atomic.Int64
			const lease, sshTarget = "local/lease", "192.0.2.7"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Vault-Token") != "local-provider-token" || r.Header.Get("X-Vault-Namespace") != "test-team" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.URL.Path == "/v1/test-mount/"+tc.route+"/test-role" {
					payload, err := io.ReadAll(r.Body)
					if err != nil {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if tc.engine == "database" {
						if r.Method != http.MethodGet || len(payload) != 0 || r.URL.RawQuery != "" {
							w.WriteHeader(http.StatusBadRequest)
							return
						}
					} else if r.Method != http.MethodPost {
						w.WriteHeader(http.StatusMethodNotAllowed)
						return
					}
					if tc.engine == "ssh" && string(payload) != `{"ip":"192.0.2.7"}` {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					issues.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": lease, "lease_duration": 90, "data": tc.data})
					return
				}
				if r.Method == http.MethodPost && r.URL.Path == "/v1/sys/leases/revoke" {
					var q struct {
						LeaseID string `json:"lease_id"`
						Sync    bool   `json:"sync"`
					}
					if json.NewDecoder(r.Body).Decode(&q) != nil || !q.Sync || q.LeaseID != lease {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					revokes.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				http.NotFound(w, r)
			}))
			defer server.Close()
			cfg := Config{BaseURL: server.URL, Engine: tc.engine, Mount: "test-mount", Role: "test-role", Namespace: "test-team", MaxTTLSec: 120}
			if tc.engine == "ssh" {
				cfg.SSHTargetIP = sshTarget
			}
			client, err := NewClient(cfg, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			cred, err := client.Issue(t.Context(), "local-provider-token")
			if err != nil {
				t.Fatal(err)
			}
			if !cred.Revocable || cred.LeaseID != lease || cred.Engine != tc.engine || cred.Username != tc.username || cred.Password != tc.password || cred.Token != tc.token || cred.ExpiresAt.IsZero() {
				t.Fatal("credential does not match engine contract")
			}
			if err := client.Revoke(context.Background(), "local-provider-token", cred.LeaseID); err != nil {
				t.Fatal(err)
			}
			if issues.Load() != 1 || revokes.Load() != 1 {
				t.Fatal("expected one upstream issue and revoke")
			}
		})
	}
}
