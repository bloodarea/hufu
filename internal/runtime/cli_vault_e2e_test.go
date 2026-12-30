// Real CLI/daemon lease flow against an isolated HTTPS Vault fixture.
package runtime

import (
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const cliVaultHandle = "database/creds/app/local-e2e-handle"
const cliVaultPassword = "local-e2e-vault-password"
const cliVaultToken = "local-e2e-vault-token"
const cliVaultSSHHandle = "ssh/creds/app/local-e2e-handle"
const cliVaultSSHOTP = "local-e2e-ssh-otp"
const cliVaultAWSHandle = "aws/sts/app/local-e2e-handle"
const cliVaultAWSKey = "ASIATESTLOCALONLY000"
const cliVaultAWSSecret = "fixture-only-aws-secret-never-used-remotely"
const cliVaultAWSSession = "local-fixture-only-aws-session"

type cliVaultFixture struct {
	url, certFile   string
	issues, revokes atomic.Int64
}

func newCLIVaultFixture(t *testing.T, dir string) *cliVaultFixture {
	t.Helper()
	f := &cliVaultFixture{certFile: filepath.Join(dir, "vault-ca.pem")}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != cliVaultToken {
			http.Error(w, "forbidden", 403)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/database/creds/app":
			if body, err := io.ReadAll(r.Body); err != nil || len(body) != 0 || r.URL.RawQuery != "" {
				http.Error(w, "database credential endpoint does not accept input", 400)
				return
			}
			f.issues.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": cliVaultHandle, "lease_duration": 120, "data": map[string]string{"username": "local-e2e-user", "password": cliVaultPassword}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/ssh/creds/app":
			var payload map[string]string
			if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload) != 1 || payload["ip"] != "192.0.2.7" {
				http.Error(w, "invalid target address", 400)
				return
			}
			f.issues.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": cliVaultSSHHandle, "lease_duration": 120, "data": map[string]string{"username": "local-e2e-user", "key": cliVaultSSHOTP}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/aws/sts/app":
			var payload map[string]string
			if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload) != 1 || payload["ttl"] != "120s" {
				http.Error(w, "invalid AWS ttl", 400)
				return
			}
			f.issues.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": cliVaultAWSHandle, "lease_duration": 120, "data": map[string]string{"access_key": cliVaultAWSKey, "secret_key": cliVaultAWSSecret, "security_token": cliVaultAWSSession}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sys/leases/revoke":
			var payload struct {
				LeaseID string `json:"lease_id"`
				Sync    bool   `json:"sync"`
			}
			if json.NewDecoder(r.Body).Decode(&payload) != nil || !payload.Sync || (payload.LeaseID != cliVaultHandle && payload.LeaseID != cliVaultSSHHandle && payload.LeaseID != cliVaultAWSHandle) {
				http.Error(w, "invalid lease", 400)
				return
			}
			f.revokes.Add(1)
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	f.url = server.URL
	if err := os.WriteFile(f.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return f
}

func exerciseCLIVault(t *testing.T, f *cliVaultFixture, db *sql.DB, dir, deviceID string, env []string, run func(...string) string) {
	t.Helper()
	for _, tc := range []struct {
		engine, metadata, leaseID, password, otp string
	}{
		{"database", `{"mount":"database","role":"app","engine":"database"}`, cliVaultHandle, cliVaultPassword, ""},
		{"ssh", `{"mount":"ssh","role":"app","engine":"ssh","ssh_target_ip":"192.0.2.7"}`, cliVaultSSHHandle, "", cliVaultSSHOTP},
	} {
		provider := "cli-vault-" + tc.engine
		if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES(?,?,'vaultdyn',?,?,0,0)`, provider, provider, f.url, tc.metadata); err != nil {
			t.Fatal(err)
		}
		seedProviderCredential(t, db, provider, cliVaultToken, env)
		if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES(?,?,?,'app','["vault:lease_issue","vault:lease_revoke"]','vault_lease',0,0)`, provider+"-policy", deviceID, provider); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, provider+"-lease.json")
		issue := run("lease", "issue", "--provider", provider, "--out", path, "--json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var receipt struct {
			ID       string `json:"credential_id"`
			Username string `json:"username"`
			Password string `json:"password"`
			Token    string `json:"token"`
		}
		if json.Unmarshal(data, &receipt) != nil || receipt.ID == "" || receipt.Username != "local-e2e-user" ||
			receipt.Password != tc.password || receipt.Token != tc.otp || strings.Contains(string(data), tc.leaseID) ||
			strings.Contains(issue, tc.password+tc.otp) || strings.Contains(issue, tc.leaseID) {
			t.Fatalf("unsafe or invalid CLI %s lease output", tc.engine)
		}
		out := run("lease", "revoke", "--provider", provider, "--credential", receipt.ID)
		var status string
		if err := db.QueryRow(`SELECT status FROM active_credentials WHERE id=?`, receipt.ID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(out) != "revoked" || status != "revoked" {
			t.Fatalf("CLI %s lease revoke was not confirmed", tc.engine)
		}
		// Use an actual portable native command. Scoped environment contents
		// and child failure/cancellation paths have dedicated subprocess tests.
		task := run("lease", "exec", "--provider", provider, "--", "git", "--version")
		if !strings.Contains(task, "git version") || strings.Contains(task, tc.password+tc.otp) {
			t.Fatal("task-bound lease did not run the child safely")
		}
		var remaining int
		if err := db.QueryRow(`SELECT count(*) FROM active_credentials WHERE provider_id=? AND status <> 'revoked'`, provider).Scan(&remaining); err != nil || remaining != 0 {
			t.Fatal("task-bound lease did not revoke before returning")
		}
	}
	if f.issues.Load() != 4 || f.revokes.Load() != 4 {
		t.Fatal("CLI database and SSH Vault issue/revoke flows not confirmed")
	}
	if os.Getenv("HUFU_RUN_NATIVE_AWS_E2E") == "1" {
		exerciseNativeAWS(t, f, db, deviceID, env, run)
	}
}

// The AWS CLI generates an authenticated Query API request against HTTP
// loopback only. The fixture checks scope/credential transport, not IAM or the
// cryptographic validity of the AWS SDK's request signature.
func exerciseNativeAWS(t *testing.T, f *cliVaultFixture, db *sql.DB, device string, env []string, run func(...string) string) {
	t.Helper()
	aws, err := exec.LookPath("aws")
	if err != nil {
		t.Fatal(err)
	}
	var stsHits atomic.Int64
	const arn = "arn:aws:sts::000000000000:assumed-role/hufu-local-fixture/test"
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.ParseForm() != nil || r.Form.Get("Action") != "GetCallerIdentity" ||
			r.Header.Get("X-Amz-Security-Token") != cliVaultAWSSession || !strings.Contains(r.Header.Get("Authorization"), "Credential="+cliVaultAWSKey+"/") ||
			!strings.Contains(r.Header.Get("Authorization"), "/us-east-1/sts/aws4_request") {
			http.Error(w, "invalid fixture request", http.StatusForbidden)
			return
		}
		stsHits.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>`+arn+`</Arn><UserId>LOCALTEST:fixture</UserId><Account>000000000000</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>fixture</RequestId></ResponseMetadata></GetCallerIdentityResponse>`)
	}))
	defer sts.Close()
	const provider = "cli-vault-aws"
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES(?,?,'vaultdyn',?,'{"mount":"aws","role":"app","engine":"aws","max_ttl_sec":120}',0,0)`, provider, provider, f.url); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, provider, cliVaultToken, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,created_at,updated_at) VALUES('cli-vault-aws-policy',?,?,'app','["vault:lease_issue","vault:lease_revoke"]','vault_lease',120,0,0)`, device, provider); err != nil {
		t.Fatal(err)
	}
	out := run("lease", "exec", "--provider", provider, "--", aws, "--endpoint-url", sts.URL, "--region", "us-east-1", "--no-cli-pager", "sts", "get-caller-identity", "--query", "Arn", "--output", "text")
	if strings.TrimSpace(out) != arn || stsHits.Load() != 1 || f.issues.Load() != 5 || f.revokes.Load() != 5 {
		t.Fatal("native AWS CLI did not complete loopback STS and lease revoke")
	}
	var remaining int
	if err := db.QueryRow(`SELECT count(*) FROM active_credentials WHERE provider_id=? AND status <> 'revoked'`, provider).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("AWS task-bound lease was not revoked before return")
	}
	t.Log("AWS NATIVE CLI E2E PASS: AWS CLI GetCallerIdentity against loopback STS using a task-only synthetic lease, synchronously revoked")
}
