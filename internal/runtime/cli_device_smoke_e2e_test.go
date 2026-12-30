// CLI device smoke helper verifies the scripted enrollment flow.
package runtime

import (
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func verifyDeviceSmokeScript(t *testing.T, root string, db *sql.DB, deviceID, cli string, clientArgs, env []string) {
	t.Helper()
	const pkg = "@smoke/private-pkg"
	const token = "isolated-smoke-npm-credential"
	const prefix = "/api/packages/fixture/npm"
	const tarball = "/" + pkg + "/-/1.0.1/private-pkg-1.0.1.tgz"
	archive := npmTestArchive(t, pkg)
	sum := sha512.Sum512(archive)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	var archives atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case prefix + tarball:
			archives.Add(1)
			_, _ = w.Write(archive)
		case prefix + "/" + pkg:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": pkg, "dist-tags": map[string]string{"latest": "1.0.1"},
				"versions": map[string]any{"1.0.1": map[string]any{
					"name": pkg, "version": "1.0.1", "dist": map[string]string{"tarball": "http://" + r.Host + prefix + tarball, "integrity": integrity},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('smoke-npm','smoke-npm','registry',?,'{"allow_private_network":true}',0,0)`, up.URL+prefix); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "smoke-npm", token, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('smoke-npm-policy',?,'smoke-npm',?,'["npm:install"]','proxy',0,0)`, deviceID, pkg); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "acceptance", "hufu-gitea-smoke.sh"))
	cmd.Env = append(append([]string{}, env...),
		"HUFU_BIN="+cli, "HUFU_GIT_PROVIDER=cli-git", "HUFU_NPM_PROVIDER=smoke-npm",
		"HUFU_GIT_UPSTREAM=https://hufu-e2e.invalid/", "HUFU_GIT_REPO=https://hufu-e2e.invalid/acme/demo.git",
		"HUFU_NPM_PACKAGE="+pkg, "HUFU_NPM_VERSION=1.0.1",
	)
	mapping := map[string]string{"--server": "HUFU_SERVER", "--data-dir": "HUFU_SMOKE_DATA_DIR",
		"--identity-file": "HUFU_SMOKE_IDENTITY_FILE", "--identity-passphrase-file": "HUFU_SMOKE_PASSPHRASE_FILE"}
	for i := 0; i+1 < len(clientArgs); i++ {
		if key := mapping[clientArgs[i]]; key != "" {
			cmd.Env = append(cmd.Env, key+"="+clientArgs[i+1])
		}
	}
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), token) {
		t.Fatal("smoke output included an upstream credential")
	}
	if err != nil || archives.Load() != 2 || strings.Count(string(out), "PASS:") != 4 {
		t.Fatalf("user-facing acceptance script did not pass: %v, archives=%d, output=%s", err, archives.Load(), out)
	}
	t.Log("User-facing Bash smoke passed four steps against actual paired Hufu binaries and isolated private Git/npm services")
	gitOnly := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "acceptance", "hufu-git-smoke.sh"))
	gitOnly.Env = cmd.Env
	if out, err := gitOnly.CombinedOutput(); err != nil || !strings.Contains(string(out), "PASS: paired Hufu device resolved private Git HEAD") {
		t.Fatal("Git-only real-machine smoke did not pass the paired loopback fixture")
	}
	refused := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "acceptance", "hufu-git-smoke.sh"))
	refused.Env = append(append([]string{}, cmd.Env...), "HUFU_GIT_REPO=https://hufu-e2e.invalid/acme/unapproved.git")
	if out, err := refused.CombinedOutput(); err == nil || strings.Contains(string(out), "PASS:") {
		t.Fatal("Git-only smoke unexpectedly succeeded for a repository outside the paired device policy")
	}
	t.Log("Git-only Bash smoke passed exact private repository and rejected an unapproved repository")
}
