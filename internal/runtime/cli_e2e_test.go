// cli_e2e_test.go opt-in verifies real hufud/hufu binaries against temporary
// server state and offline upstreams. The client uses the OS secure store by
// default, or a temporary encrypted key with HUFU_CLI_E2E_HEADLESS=1;
// no private key, KEK or passphrase is written to the receipt or command line.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/bloodarea/hufu/internal/testutil"
	"github.com/bloodarea/hufu/internal/tunnel"
)

type cliReceiptBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *cliReceiptBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *cliReceiptBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.String() }

func TestRealCLIBindApproveAndProxy(t *testing.T) {
	if os.Getenv("HUFU_RUN_CLI_E2E") != "1" {
		t.Skip("opt in with HUFU_RUN_CLI_E2E=1; uses real binaries and OS secure storage")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	env := os.Environ()
	// Remove inherited runtime knobs, including any real deployment credentials.
	clean := env[:0]
	for _, v := range env {
		if !strings.HasPrefix(strings.ToUpper(v), "HUFU_") {
			clean = append(clean, v)
		}
	}
	random := func() string {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	env = append(clean, "HUFU_KEK="+random(), "HUFU_IDENTITY_FILE="+filepath.Join(dir, "server.identity"), "HUFU_IDENTITY_PASSPHRASE="+random(), "HUFU_DATA_DIR="+filepath.Join(dir, "server"), "HUFU_DATABASE_PATH="+filepath.Join(dir, "server", "hufu.db"))
	vault := newCLIVaultFixture(t, dir)
	bao := openActualOpenBaoSSH(t, dir)
	caPath := vault.certFile
	if bao != nil {
		mockCA, err := os.ReadFile(vault.certFile)
		if err != nil {
			t.Fatal(err)
		}
		baoCA, err := os.ReadFile(bao.ca)
		if err != nil {
			t.Fatal(err)
		}
		caPath = filepath.Join(dir, "fixture-cas.pem")
		if err := os.WriteFile(caPath, append(mockCA, baoCA...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	env = append(env, "SSL_CERT_FILE="+caPath)
	runWithEnv := func(childEnv []string, cwd, name string, args ...string) string {
		t.Helper()
		t.Logf("COMMAND: %s %s", name, strings.Join(args, " "))
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = cwd
		cmd.Env = childEnv
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			code = -1
			if cmd.ProcessState != nil {
				code = cmd.ProcessState.ExitCode()
			}
		}
		t.Logf("OUTPUT:\n%sEXIT: %d", out, code)
		if err != nil {
			t.Fatalf("command failed: %v", err)
		}
		return string(out)
	}
	run := func(cwd, name string, args ...string) string {
		t.Helper()
		return runWithEnv(env, cwd, name, args...)
	}
	serverTags := "nogui"
	headless := os.Getenv("HUFU_CLI_E2E_HEADLESS") == "1"
	if headless {
		serverTags += ",purego"
	}
	serverExe := filepath.Join(dir, "hufud.exe")
	clientExe := filepath.Join(dir, "hufu.exe")
	run(root, "go", "build", "-tags", serverTags, "-o", serverExe, "./cmd/hufud")
	run(root, "go", "build", "-o", clientExe, "./cmd/hufu")
	args := []string{"serve", "--web", "--data-dir", filepath.Join(dir, "server"), "--admin-listen", "127.0.0.1:0", "--tunnel-listen", "127.0.0.1:0"}
	t.Logf("ENVIRONMENT: HUFU_KEK=<random 32B base64>; HUFU_IDENTITY_FILE=<temporary encrypted file>; HUFU_IDENTITY_PASSPHRASE=<random, not logged>")
	t.Logf("COMMAND: %s %s", serverExe, strings.Join(args, " "))
	server := exec.Command(serverExe, args...)
	server.Dir = root
	server.Env = env
	var logs cliReceiptBuffer
	server.Stdout = &logs
	server.Stderr = &logs
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = server.Process.Kill()
		err := server.Wait()
		code := server.ProcessState.ExitCode()
		t.Logf("CLEANUP: terminate temporary hufud; exit=%d (expected forced test cleanup), wait=%v", code, err)
	}()
	ready := regexp.MustCompile(`admin_spki=(sha256:[a-f0-9]{64}) tunnel_spki=(sha256:[a-f0-9]{64}) admin=(\S+) tunnel=(\S+)`)
	var match []string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		match = ready.FindStringSubmatch(logs.String())
		if len(match) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(match) == 0 {
		t.Fatalf("hufud not ready: %s", logs.String())
	}
	t.Logf("OUTPUT:\n%sEXIT: running (ready)", logs.String())
	address, pin := match[4], match[2]
	clientArgs := []string{"--data-dir", filepath.Join(dir, "client"), "--server", address}
	loadDevice := func() (*identity.Device, error) {
		return identity.LoadDevice(identity.NewKeyringStore("hufu"), "hufu-client")
	}
	if headless {
		identityPath := filepath.Join(dir, "client.identity")
		passphrasePath := filepath.Join(dir, "client.pass")
		passphrase := []byte(random())
		defer clear(passphrase)
		passphraseFile, err := identity.CreateOwnerOnlyFile(passphrasePath)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := passphraseFile.Write(passphrase)
		closeErr := passphraseFile.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal("write temporary client identity passphrase")
		}
		clientArgs = append(clientArgs, "--identity-file", identityPath, "--identity-passphrase-file", passphrasePath)
		loadDevice = func() (*identity.Device, error) {
			return identity.LoadEncryptedFile(identityPath, passphrase)
		}
	}
	run(root, clientExe, append(append([]string{}, clientArgs...), "trust", "add", "--server", address, "--pin", pin, "--json")...)
	bindOutput := run(root, clientExe, append(append([]string{}, clientArgs...), "bind", "--json")...)
	var binding struct {
		Code   string `json:"code"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(bindOutput), &binding); err != nil || len(binding.Code) != 8 || binding.Status != "pending" {
		t.Fatalf("bind output=%q err=%v", bindOutput, err)
	}
	device, err := loadDevice()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := device.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	trust := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: filepath.Join(dir, "client", "trust")})
	ping := func(want protocol.ErrorCode) {
		t.Helper()
		t.Logf("COMMAND: C4 Ping using same hufu-client identity, server=%s", address)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := tunnel.DialTLS(ctx, address, device, trust, tunnel.ClientOptions{})
		if err != nil {
			t.Fatal(err)
		}
		session, err := tunnel.NewClientSession(conn, tunnel.SessionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		response, err := tunnelControlCall(t, session, "Ping", map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("OUTPUT: error=%q payload=%s\nEXIT: 0", response.Error, response.Payload)
		if response.Error != want {
			t.Fatalf("Ping error=%s want=%s", response.Error, want)
		}
	}
	ping(protocol.ErrUnauthenticated)
	db, err := sqlite.Open(context.Background(), filepath.Join(dir, "server", "hufu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var pending string
	var hashLen int
	var hash []byte
	if err := db.QueryRow(`SELECT status,length(code_hash),code_hash FROM device_bind_requests WHERE fingerprint=?`, fingerprint).Scan(&pending, &hashLen, &hash); err != nil {
		t.Fatal(err)
	}
	t.Logf("COMMAND: SQL SELECT status,length(code_hash) FROM device_bind_requests WHERE fingerprint=<same device>\nOUTPUT: status=%s code_hash_bytes=%d no_plaintext_code=%t\nEXIT: 0", pending, hashLen, !bytes.Contains(hash, []byte(binding.Code)))
	if pending != "pending" || hashLen != 32 || bytes.Contains(hash, []byte(binding.Code)) {
		t.Fatal("unsafe bind persistence")
	}
	t.Logf("ADMIN ENVIRONMENT: HUFU_DATA_DIR=%s HUFU_DATABASE_PATH=%s", filepath.Join(dir, "server"), filepath.Join(dir, "server", "hufu.db"))
	run(root, serverExe, "admin", "device", "list")
	run(root, serverExe, "admin", "device", "approve", binding.Code)
	var deviceID, state string
	var policies int
	if err := db.QueryRow(`SELECT id,status FROM devices WHERE fingerprint=?`, fingerprint).Scan(&deviceID, &state); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM policies WHERE device_id=?`, deviceID).Scan(&policies); err != nil {
		t.Fatal(err)
	}
	t.Logf("COMMAND: SQL SELECT id,status FROM devices WHERE fingerprint=<same device>; SELECT COUNT(*) FROM policies WHERE device_id=<same device>\nOUTPUT: device_id=%s status=%s policies=%d\nEXIT: 0", deviceID, state, policies)
	if state != "active" || policies != 0 {
		t.Fatal("approval must activate without granting policies")
	}
	ping("")
	status := run(root, clientExe, append(append([]string{}, clientArgs...), "status", "--connect", "--json")...)
	if !strings.Contains(status, `"connection": "connected"`) {
		t.Fatal("CLI status did not connect")
	}
	exerciseCLIVault(t, vault, db, dir, deviceID, env, func(args ...string) string {
		return run(root, clientExe, append(append([]string{}, clientArgs...), args...)...)
	})
	exerciseActualOpenBaoSSH(t, bao, db, dir, deviceID, env, func(args ...string) string {
		return run(root, clientExe, append(append([]string{}, clientArgs...), args...)...)
	})
	exerciseActualOpenBaoPostgres(t, bao, db, dir, deviceID, env, func(args ...string) string {
		return run(root, clientExe, append(append([]string{}, clientArgs...), args...)...)
	})
	verifyCLIModelDownloads(t, db, deviceID, clientExe, clientArgs, env)
	// Use an httptest wrapper to prove traffic reaches the upstream over Proxy
	// Streams. Private network access is enabled only by server provider config.
	registry, err := testutil.NewNpmRegistryServer(testutil.NpmPackage{Name: "@ctldisp/pkg", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	var npmHits atomic.Int64
	npmUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { npmHits.Add(1); registry.ServeHTTP(w, r) }))
	defer npmUpstream.Close()
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-npm','cli-npm','registry',?,'{"allow_private_network":true}',0,0)`, npmUpstream.URL); err != nil {
		t.Fatal(err)
	}
	// A provider without a stored credential is refused by the proxy, so the row
	// must carry the same envelope the admin write path produces.
	seedProviderCredential(t, db, "cli-npm", `{"token":"synthetic-e2e-npm-token"}`, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-npm-policy',?,'cli-npm','@ctldisp/pkg','["npm:install"]','proxy',0,0)`, deviceID); err != nil {
		t.Fatal(err)
	}
	runWithEnv(offlineNPMFixtureEnv(env, npmUpstream.URL), dir, clientExe, append(append([]string{}, clientArgs...), "exec", "--provider", "cli-npm", "--scope", "@ctldisp", "--", "npm", "view", "@ctldisp/pkg", "version", "--fetch-retries=0", "--fetch-timeout=10000", "--cache", filepath.Join(dir, "npm-cache"))...)
	if npmHits.Load() == 0 {
		t.Fatal("npm did not reach httptest upstream")
	}
	t.Logf("PROXY EVIDENCE: npm upstream_requests=%d via registered server origin and C4 Proxy Stream", npmHits.Load())
	verifyCLINPMPublish(t, db, deviceID, clientExe, clientArgs, env)
	verifyCLIGiteaWrites(t, db, deviceID, clientExe, clientArgs, env)
	verifyCLIGitHubAppActions(t, db, deviceID, clientExe, clientArgs, env)
	verifyCLIPyPI(t, db, deviceID, clientExe, clientArgs, env)
	verifyCLICargo(t, db, deviceID, clientExe, clientArgs, env)
	verifyCLIOCI(t, db, deviceID, clientExe, clientArgs, env)
	// An empty bare repo is sufficient for a real smart-HTTP ls-remote request.
	bare := filepath.Join(dir, "demo.git")
	run(dir, "git", "init", "--bare", bare)

	if os.Getenv("HUFU_RUN_DEVICE_SMOKE_E2E") == "1" {
		// Use a commit so the acceptance script can verify the actual HEAD.
		repo := filepath.Join(dir, "seed")
		run(dir, "git", "init", "-b", "main", repo)
		run(repo, "git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", "isolated acceptance fixture")
		run(repo, "git", "push", bare, "main")
		run(dir, "git", "--git-dir="+bare, "symbolic-ref", "HEAD", "refs/heads/main")
	}
	gitFixture, err := testutil.NewGitSmartHTTPServer(bare)
	if err != nil {
		t.Fatal(err)
	}
	defer gitFixture.Close()
	var gitHits atomic.Int64
	gitUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gitHits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/acme/nested/demo.git/") {
			r.URL.Path = "/acme/" + strings.TrimPrefix(r.URL.Path, "/acme/nested/")
		}
		gitFixture.ServeHTTP(w, r)
	}))
	defer gitUpstream.Close()
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-git','cli-git','genericgit',?,'{"allow_private_network":true}',0,0)`, gitUpstream.URL); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "cli-git", `{"token":"synthetic-e2e-git-pat"}`, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-git-policy',?,'cli-git','acme/demo','["git:pull"]','proxy',0,0)`, deviceID); err != nil {
		t.Fatal(err)
	}
	run(dir, clientExe, append(append([]string{}, clientArgs...), "exec", "--provider", "cli-git", "--upstream", "https://hufu-e2e.invalid/", "--", "git", "ls-remote", "https://hufu-e2e.invalid/acme/demo.git")...)
	if gitHits.Load() == 0 {
		t.Fatal("git did not reach httptest upstream")
	}
	t.Logf("PROXY EVIDENCE: git upstream_requests=%d via registered server origin and C4 Proxy Stream", gitHits.Load())
	beforeNested := gitHits.Load()
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-nested-git-policy',?,'cli-git','acme/nested/demo','["git:pull"]','proxy',0,0)`, deviceID); err != nil {
		t.Fatal(err)
	}
	run(dir, clientExe, append(append([]string{}, clientArgs...), "exec", "--provider", "cli-git", "--upstream", "https://hufu-e2e.invalid/", "--", "git", "ls-remote", "https://hufu-e2e.invalid/acme/nested/demo.git")...)
	if gitHits.Load() <= beforeNested {
		t.Fatal("nested Git repo did not reach isolated upstream")
	}
	t.Log("PROXY EVIDENCE: nested Git repo succeeded with exact grant")

	if os.Getenv("HUFU_RUN_DEVICE_SMOKE_E2E") == "1" {
		verifyDeviceSmokeScript(t, root, db, deviceID, clientExe, clientArgs, env)
	}

	verifyCLIOAuthGit(t, db, deviceID, env, gitFixture, func(args ...string) string {
		return run(dir, clientExe, append(append([]string{}, clientArgs...), args...)...)
	})
	exerciseStandaloneServe(t, clientExe, dir, env, clientArgs, &npmHits)
	t.Log("RESULT: real binary bind/approve active; same identity Ping rejected before approval and successful after; npm+git proxy verified")
}

// seedProviderCredential writes the envelope the admin API would produce, using
// the same AAD and KEK version the decrypt path expects. The external hufud
// process owns the live database, so the test stamps the row directly instead of
// calling the admin API (which would need a provisioned administrator).
func seedProviderCredential(t *testing.T, db *sql.DB, id, plaintext string, env []string) {
	t.Helper()
	var kek string
	for _, kv := range env {
		if strings.HasPrefix(kv, "HUFU_KEK=") {
			kek = strings.TrimPrefix(kv, "HUFU_KEK=")
		}
	}
	if kek == "" {
		t.Fatal("HUFU_KEK missing from the e2e environment")
	}
	raw, err := base64.StdEncoding.DecodeString(kek)
	if err != nil || len(raw) != secret.KEKSize {
		t.Fatalf("synthetic KEK length %d", len(raw))
	}
	aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", 1)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secret.Encrypt(context.Background(), testKeys{key: raw}, aad, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE providers SET secrets_ciphertext=?,secrets_nonce=?,dek_wrapped=?,dek_wrapped_nonce=?,kek_version=?,crypto_version=? WHERE id=?`,
		envelope.Ciphertext, envelope.Nonce, envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.KEKVersion, envelope.CryptoVersion, id); err != nil {
		t.Fatal(err)
	}
}
