// Opt-in native Git/npm write verification against a disposable loopback Gitea.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func verifyCLIGiteaWrites(t *testing.T, db *sql.DB, device, cli string, global, env []string) {
	t.Helper()
	bin := os.Getenv("HUFU_GITEA_TEST_BINARY")
	if bin == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	dir := t.TempDir()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	origin := "http://" + addr
	cfg := filepath.Join(dir, "app.ini")
	ini := fmt.Sprintf(`APP_NAME = Fixture
RUN_MODE = prod
WORK_PATH = %s
[server]
HTTP_ADDR = 127.0.0.1
HTTP_PORT = %s
ROOT_URL = %s/
APP_DATA_PATH = %s
DISABLE_SSH = true
[database]
DB_TYPE = sqlite3
PATH = %s
[repository]
ROOT = %s
[security]
INSTALL_LOCK = true
[service]
DISABLE_REGISTRATION = true
[actions]
ENABLED = false
[packages]
ENABLED = true
`, dir, strings.Split(addr, ":")[1], origin, filepath.Join(dir, "data"), filepath.Join(dir, "gitea.db"), filepath.Join(dir, "repos"))
	if err := os.WriteFile(cfg, []byte(ini), 0600); err != nil {
		t.Fatal(err)
	}
	gitea := func(args ...string) *exec.Cmd {
		p := exec.CommandContext(ctx, bin, append([]string{"--work-path", dir, "--config", cfg}, args...)...)
		p.Dir = dir
		p.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "USER=agent", "GITEA_WORK_DIR=" + dir, "GITEA_CUSTOM=" + dir}
		return p
	}
	web := gitea("web")
	if err := web.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = web.Process.Kill(); _ = web.Wait() }()
	httpClient := &http.Client{Transport: &http.Transport{}, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for i := 0; ; i++ {
		r, e := httpClient.Get(origin + "/api/v1/version")
		if e == nil {
			_ = r.Body.Close()
			if r.StatusCode == 200 {
				break
			}
		}
		if i == 100 {
			t.Fatal("disposable Gitea failed to initialize")
		}
		time.Sleep(100 * time.Millisecond)
	}
	material := make([]byte, 24)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	password := "Az!" + hex.EncodeToString(material)
	// Gitea's fixture-only admin CLI requires --password; it uses a random,
	// short-lived password for this isolated server, never a caller credential.
	if err := gitea("admin", "user", "create", "--username", "fixtureowner", "--email", "fixture@example.invalid", "--password", password, "--admin", "--must-change-password=false").Run(); err != nil {
		t.Fatalf("create disposable Gitea user: %v", err)
	}
	var token string
	api := func(path string, params any, dest any) int {
		t.Helper()
		var body bytes.Buffer
		method := "GET"
		if params != nil {
			method = "POST"
			if err := json.NewEncoder(&body).Encode(params); err != nil {
				t.Fatal(err)
			}
		}
		r, err := http.NewRequestWithContext(ctx, method, origin+path, &body)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if token == "" {
			r.SetBasicAuth("fixtureowner", password)
		} else {
			r.Header.Set("Authorization", "token "+token)
		}
		response, err := httpClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if dest != nil && response.StatusCode < 300 && json.NewDecoder(response.Body).Decode(dest) != nil {
			t.Fatal("invalid fixture API response")
		}
		return response.StatusCode
	}
	var login struct{ SHA1 string }
	if api("/api/v1/users/fixtureowner/tokens", map[string]any{"name": "local-write-e2e", "scopes": []string{"all"}}, &login) != 201 || login.SHA1 == "" {
		t.Fatal("fixture PAT creation failed")
	}
	token = login.SHA1
	if api("/api/v1/orgs", map[string]any{"username": "privateorg", "visibility": "private"}, nil) != 201 {
		t.Fatal("fixture organization creation failed")
	}
	if api("/api/v1/orgs/privateorg/repos", map[string]any{"name": "demo", "private": true, "auto_init": true, "default_branch": "main"}, nil) != 201 {
		t.Fatal("fixture repository creation failed")
	}

	registry := origin + "/api/packages/privateorg/npm"
	credential, _ := json.Marshal(map[string]string{"token": token, "username": "fixtureowner"})
	register := func(id, kind, base, pkg, read string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES(?,?,?,?,'{"allow_private_network":true}',0,0)`, id, id, kind, base); err != nil {
			t.Fatal(err)
		}
		seedProviderCredential(t, db, id, string(credential), env)
		if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES(?,?,?,?,?,'proxy',0,0)`, id, device, id, pkg, read); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(id, actions string) {
		t.Helper()
		if _, err := db.Exec(`UPDATE policies SET actions_json=? WHERE id=?`, actions, id); err != nil {
			t.Fatal(err)
		}
	}
	const packageName = "@privateorg/write-fixture"
	register("actual-gitea-git", "genericgit", origin, "privateorg/demo", `["git:pull"]`)
	register("actual-gitea-npm", "registry", registry, packageName, `["npm:install"]`)
	clean := offlineNPMFixtureEnv(env, registry+"/")
	run := func(dir string, allowed bool, name string, args ...string) string {
		t.Helper()
		proc := exec.CommandContext(ctx, name, args...)
		proc.Dir, proc.Env = dir, clean
		out, err := proc.CombinedOutput()
		if bytes.Contains(out, []byte(token)) {
			t.Fatal("fixture credential appeared in command output")
		}
		if (err == nil) != allowed || !allowed && !bytes.Contains(out, []byte("403")) {
			t.Fatalf("%s exit=%v wanted success=%t (forbidden=%t, auth failure=%t)", filepath.Base(name), err, allowed, bytes.Contains(out, []byte("403")), bytes.Contains(out, []byte("401")))
		}
		return strings.TrimSpace(string(out))
	}
	hufu := func(dir string, allowed bool, args ...string) string {
		return run(dir, allowed, cli, append(append([]string{}, global...), args...)...)
	}
	repo := filepath.Join(dir, "client-repo")
	run(dir, true, "git", "init", "-b", "smoke", repo)
	run(repo, true, "git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", "fixture commit")
	expected := run(repo, true, "git", "rev-parse", "HEAD")
	const gitBase = "https://actual-gitea.invalid/"
	const branch = "refs/heads/smoke"
	gitArgs := func(enable bool, verb string, arguments ...string) []string {
		a := []string{"exec", "--provider", "actual-gitea-git", "--upstream", gitBase}
		if enable {
			a = append(a, "--allow-push")
		}
		return append(append(a, "--", "git", verb, gitBase+"privateorg/demo.git"), arguments...)
	}
	const branchAPI = "/api/v1/repos/privateorg/demo/branches/smoke"
	hufu(repo, false, gitArgs(true, "push", "HEAD:"+branch)...)
	if api(branchAPI, nil, nil) != 404 {
		t.Fatal("server-denied Git write reached repository")
	}
	grant("actual-gitea-git", `["git:pull","git:push"]`)
	hufu(repo, false, gitArgs(false, "push", "HEAD:"+branch)...)
	if api(branchAPI, nil, nil) != 404 {
		t.Fatal("client-denied Git write reached repository")
	}
	hufu(repo, true, gitArgs(true, "push", "HEAD:"+branch)...)
	if got := hufu(repo, true, gitArgs(false, "ls-remote", branch)...); got != expected+"\t"+branch {
		t.Fatal("pushed commit not verified by native Git read")
	}
	clone := filepath.Join(dir, "clone")
	hufu(dir, true, "exec", "--provider", "actual-gitea-git", "--upstream", gitBase, "--", "git", "clone", "--branch", "smoke", gitBase+"privateorg/demo.git", clone)
	if got := run(clone, true, "git", "rev-parse", "HEAD"); got != expected {
		t.Fatal("native Git clone did not contain the pushed commit")
	}
	t.Log("GITEA GIT PASS: server deny; client deny; positive push, ls-remote and native clone")

	pkgDir := filepath.Join(dir, "client-package")
	if err := os.Mkdir(pkgDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"`+packageName+`","version":"1.0.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	npm := func(cwd string, allowed, enable bool, verb string, args ...string) {
		t.Helper()
		a := []string{"exec", "--provider", "actual-gitea-npm", "--scope", "@privateorg"}
		if enable {
			a = append(a, "--allow-publish")
		}
		a = append(append(a, "--", "npm", verb), args...)
		hufu(cwd, allowed, append(a, "--registry", registry+"/", "--no-audit", "--no-fund", "--ignore-scripts", "--fetch-retries=0", "--fetch-timeout=10000", "--cache", t.TempDir())...)
	}
	const packageAPI = "/api/v1/packages/privateorg/npm/write-fixture/1.0.0"
	npm(pkgDir, false, true, "publish", ".")
	if api(packageAPI, nil, nil) != 404 {
		t.Fatal("server-denied npm write reached registry")
	}
	grant("actual-gitea-npm", `["npm:install","npm:publish"]`)
	npm(pkgDir, false, false, "publish", ".")
	if api(packageAPI, nil, nil) != 404 {
		t.Fatal("client-denied npm write reached registry")
	}
	npm(pkgDir, true, true, "publish", ".")
	install := t.TempDir()
	npm(install, true, false, "install", packageName+"@1.0.0")
	npm(install, true, false, "ci")
	var installed struct{ Name, Version string }
	data, err := os.ReadFile(filepath.Join(install, "node_modules", "@privateorg", "write-fixture", "package.json"))
	if err != nil || json.Unmarshal(data, &installed) != nil || installed.Name != packageName || installed.Version != "1.0.0" {
		t.Fatal("published package not verified by native npm readback")
	}
	t.Log("GITEA NPM PASS: server deny; client deny; positive publish; private install and fresh-cache ci")
	// Verify the actual vendor catalogue wire shape independently of our TLS
	// transport fixture; no assertion is made about the user's real account.
	var catalog []struct {
		Name string
		Type string
	}
	if api("/api/v1/packages/privateorg?type=npm&page=1&limit=50", nil, &catalog) != 200 {
		t.Fatal("private Gitea package listing failed")
	}
	found := false
	for _, item := range catalog {
		found = found || item.Name == packageName && (item.Type == "npm" || item.Type == "")
	}
	if !found {
		t.Fatalf("Gitea did not list the exact package scope: %+v", catalog)
	}
	var repos []struct {
		FullName string `json:"full_name"`
	}
	if api("/api/v1/user/repos?page=1&limit=50", nil, &repos) != 200 {
		t.Fatal("private Gitea repository listing failed")
	}
	found = false
	for _, repo := range repos {
		found = found || repo.FullName == "privateorg/demo"
	}
	if !found {
		t.Fatal("Gitea did not list the exact private repository")
	}
	t.Log("GITEA CATALOG PASS: exact private repo and scoped npm package names in the real Gitea APIs")

}
