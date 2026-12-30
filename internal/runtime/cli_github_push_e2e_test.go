// Real helper CLI against a synthetic local GitHub App issuer. No upstream
// writes and no credential is emitted in the test output.
package runtime

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func verifyCLIGitHubAppActions(t *testing.T, db *sql.DB, device, cli string, global, env []string) {
	t.Helper()
	var reads, otherReads, writes, bad atomic.Int32
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var payload struct {
			Repositories []int64 `json:"repository_ids"`
			Permissions  map[string]string
		}
		if req.Method != "POST" || req.URL.Path != "/app/installations/23/access_tokens" || json.NewDecoder(req.Body).Decode(&payload) != nil || len(payload.Repositories) != 1 || (payload.Repositories[0] != 42 && payload.Repositories[0] != 43) {
			bad.Add(1)
			w.WriteHeader(400)
			return
		}
		switch payload.Permissions["contents"] {
		case "read":
			if payload.Repositories[0] == 42 {
				reads.Add(1)
			} else {
				otherReads.Add(1)
			}
		case "write":
			if payload.Repositories[0] != 42 {
				bad.Add(1)
				w.WriteHeader(400)
				return
			}
			writes.Add(1)
		default:
			bad.Add(1)
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"token": "fixture-short-token", "expires_at": time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339)})
	}))
	defer issuer.Close()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	defer clear(pemKey)
	secretJSON, _ := json.Marshal(map[string]string{"private_key_pem": string(pemKey)})
	defer clear(secretJSON)
	config, _ := json.Marshal(providerRuntimeConfig{AppID: "7", InstallationID: 23, Repositories: map[string]int64{"owner/repo": 42, "owner/other": 43}, APIBaseURL: issuer.URL})
	if _, e = db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-github-action','cli-github-action','githubapp','https://github-fixture.invalid',?,0,0)`, string(config)); e != nil {
		t.Fatal(e)
	}
	seedProviderCredential(t, db, "cli-github-action", string(secretJSON), env)
	if _, e = db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,created_at,updated_at) VALUES('cli-github-action-policy',?,'cli-github-action','owner/repo','["git:pull"]','short_token',60,0,0)`, device); e != nil {
		t.Fatal(e)
	}
	call := func(repo string, write, want bool) {
		args := append(append([]string{}, global...), "git-helper")
		if write {
			args = append(args, "--allow-push")
		}
		args = append(args, "get")
		proc := exec.CommandContext(t.Context(), cli, args...)
		proc.Env = env
		proc.Stdin = strings.NewReader("protocol=https\nhost=github-fixture.invalid\npath=" + repo + ".git\n\n")
		out, err := proc.Output()
		hasCredential := strings.Contains(string(out), "password=")
		clear(out)
		if (err == nil) != want || hasCredential != want {
			t.Fatalf("unexpected helper outcome (write=%t want=%t)", write, want)
		}
	}
	call("owner/repo", false, true)
	call("owner/repo", true, false)
	call("owner/other", false, false)
	if _, e = db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,created_at,updated_at) VALUES('cli-github-action-policy-2',?,'cli-github-action','owner/other','["git:pull"]','short_token',60,0,0)`, device); e != nil {
		t.Fatal(e)
	}
	call("owner/other", false, true)
	if _, e = db.Exec(`UPDATE policies SET actions_json='["git:pull","git:push"]' WHERE id='cli-github-action-policy'`); e != nil {
		t.Fatal(e)
	}
	call("owner/repo", false, true)
	call("owner/other", true, false)
	call("owner/unregistered", false, false)
	call("owner/repo", true, true)
	if reads.Load() != 2 || otherReads.Load() != 1 || writes.Load() != 1 || bad.Load() != 0 {
		t.Fatal("helper did not request exact repository and intended permissions")
	}
	t.Log("one GitHub App installation: independently allowed two repositories, denied ungranted reads/writes, issued write only with explicit push and repository grant")
}
