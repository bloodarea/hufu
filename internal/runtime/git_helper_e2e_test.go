// git_helper_e2e_test.go opt-in drives the real hufu executable's git-helper
// subcommand against a real hufud binary and a synthetic GitHub App upstream.
// It closes the M4-01 gap "git-helper short-token opt-in E2E was not run".
// Receipts log only presence booleans, lengths and row counts: never a token,
// private key, KEK or passphrase.
package runtime

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

// Set HUFU_CLI_E2E_HEADLESS=1 with HUFU_RUN_CLI_E2E=1 to use explicit
// encrypted device storage and the pure-Go server build in headless CI.
const shortTokenRedaction = "<redacted-short-token>"

// TestRealCLIGitHelperShortToken exercises the whole short-token path with real
// binaries: hufu git-helper get -> pinned TLS/C4 -> IssueShortToken ->
// encrypted active_credentials row + audit, with a synthetic GitHub App API.
func TestRealCLIGitHelperShortToken(t *testing.T) {
	if os.Getenv("HUFU_RUN_CLI_E2E") != "1" {
		t.Skip("opt in with HUFU_RUN_CLI_E2E=1; uses real binaries and OS secure storage")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	random := func() string {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	kek := random()
	env := os.Environ()
	clean := env[:0]
	for _, v := range env {
		if !strings.HasPrefix(strings.ToUpper(v), "HUFU_") {
			clean = append(clean, v)
		}
	}
	env = append(clean,
		"HUFU_KEK="+kek,
		"HUFU_IDENTITY_FILE="+filepath.Join(dir, "server.identity"),
		"HUFU_IDENTITY_PASSPHRASE="+random(),
		"HUFU_DATA_DIR="+filepath.Join(dir, "server"),
		"HUFU_DATABASE_PATH="+filepath.Join(dir, "server", "hufu.db"),
	)
	run := func(cwd, stdin, name string, args ...string) (string, int) {
		t.Helper()
		t.Logf("COMMAND: %s %s", name, strings.Join(args, " "))
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = cwd
		cmd.Env = env
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var captured cliReceiptBuffer
		cmd.Stdout = &captured
		cmd.Stderr = &captured
		err := cmd.Run()
		code := 0
		if err != nil {
			code = -1
			if cmd.ProcessState != nil {
				code = cmd.ProcessState.ExitCode()
			}
		}
		out := captured.String()
		t.Logf("OUTPUT:\n%sEXIT: %d", out, code)
		return out, code
	}

	// Synthetic GitHub App upstream. No real credential leaves this process.
	appToken := "ghs_synthetic_" + random()[:24]
	var apiHits, revokeHits atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/installation/token" {
			revokeHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		apiHits.Add(1)
		var wire struct {
			RepositoryIDs []int64 `json:"repository_ids"`
			Permissions   struct {
				Contents string `json:"contents"`
			} `json:"permissions"`
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = json.Unmarshal(body, &wire)
		if r.Method != http.MethodPost || r.URL.Path != "/app/installations/23/access_tokens" ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
			len(wire.RepositoryIDs) != 1 || wire.RepositoryIDs[0] != 42 ||
			wire.Permissions.Contents != "read" {
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      appToken,
			"expires_at": time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339),
		})
	}))
	defer api.Close()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	const providerHost = "git.shorttoken.invalid"
	providerConfig, _ := json.Marshal(map[string]any{
		"app_id":          "7",
		"installation_id": 23,
		"repositories":    map[string]int64{"owner/repo": 42},
		"api_base_url":    api.URL,
	})
	credential, _ := json.Marshal(map[string]string{"private_key_pem": privatePEM})

	headless := os.Getenv("HUFU_CLI_E2E_HEADLESS") == "1"
	serverTags := "nogui"
	if headless {
		serverTags += ",purego"
	}
	serverExe := filepath.Join(dir, "hufud.exe")
	clientExe := filepath.Join(dir, "hufu.exe")
	if _, code := run(root, "", "go", "build", "-tags", serverTags, "-o", serverExe, "./cmd/hufud"); code != 0 {
		t.Fatal("build hufud")
	}
	if _, code := run(root, "", "go", "build", "-o", clientExe, "./cmd/hufu"); code != 0 {
		t.Fatal("build hufu")
	}

	t.Logf("ENVIRONMENT: HUFU_KEK=<random 32B base64>; identity=<temporary encrypted file>")
	server := exec.Command(serverExe, "serve", "--web", "--data-dir", filepath.Join(dir, "server"), "--admin-listen", "127.0.0.1:0", "--tunnel-listen", "127.0.0.1:0")
	server.Dir = root
	server.Env = env
	var logs cliReceiptBuffer
	server.Stdout, server.Stderr = &logs, &logs
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = server.Process.Kill()
		_ = server.Wait()
		t.Log("CLEANUP: forced termination of temporary hufud (expected for test teardown)")
	}()
	ready := regexp.MustCompile(`admin_spki=(sha256:[a-f0-9]{64}) tunnel_spki=(sha256:[a-f0-9]{64}) admin=(\S+) tunnel=(\S+)`)
	var match []string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if match = ready.FindStringSubmatch(logs.String()); len(match) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(match) == 0 {
		t.Fatalf("hufud not ready: %s", logs.String())
	}
	tunnelAddr, tunnelPin := match[4], match[2]
	t.Logf("READY: admin_spki separated from tunnel_spki; tunnel=%s pin=%s…", tunnelAddr, tunnelPin[:16])

	clientArgs := []string{"--data-dir", filepath.Join(dir, "client"), "--server", tunnelAddr}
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
	out, code := run(root, "", clientExe, append(append([]string{}, clientArgs...), "trust", "add", "--server", tunnelAddr, "--pin", tunnelPin, "--json")...)
	if code != 0 || !strings.Contains(out, `"trusted":true`) {
		t.Fatalf("trust add failed: %s", out)
	}
	bindOut, code := run(root, "", clientExe, append(append([]string{}, clientArgs...), "bind", "--json")...)
	if code != 0 {
		t.Fatalf("bind failed: %s", bindOut)
	}
	var binding struct {
		Code   string `json:"code"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(bindOut), &binding); err != nil || len(binding.Code) != 8 {
		t.Fatalf("bind output=%q err=%v", bindOut, err)
	}
	if _, code := run(root, "", serverExe, "admin", "device", "approve", binding.Code); code != 0 {
		t.Fatalf("approve failed")
	}

	// Seed the provider, policy and envelope-encrypted credential through a
	// control-plane instance so the daemon keeps its single live DB view.
	kekBytes, err := base64.StdEncoding.DecodeString(kek)
	if err != nil || len(kekBytes) != secret.KEKSize {
		t.Fatalf("synthetic KEK length=%d", len(kekBytes))
	}
	cfg := Config{
		DataDir:      filepath.Join(dir, "server"),
		DatabasePath: filepath.Join(dir, "server", "hufu.db"),
		AdminAddr:    "127.0.0.1:0", TunnelAddr: "127.0.0.1:0",
		KeyProvider:   testKeys{key: kekBytes},
		IdentityStore: &testIdentityStore{},
		Logger:        log.New(io.Discard, "", 0),
		DrainTimeout:  2 * time.Second,
	}
	plane, err := OpenControlPlane(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	device, err := loadDevice()
	if err != nil {
		t.Fatalf("load enrolled device: %v", err)
	}
	fingerprint, err := device.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlite.Open(context.Background(), cfg.DatabasePath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	var deviceID string
	if err := db.QueryRow(`SELECT id FROM devices WHERE fingerprint=?`, fingerprint).Scan(&deviceID); err != nil {
		t.Fatalf("resolve device id: %v", err)
	}
	_ = db.Close()
	if _, err := plane.DB().ExecContext(context.Background(),
		`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('app','app','githubapp',?,?,0,0)`,
		"https://"+providerHost, string(providerConfig)); err != nil {
		t.Fatalf("insert provider: %v", err)
	}
	if _, err := plane.DB().ExecContext(context.Background(),
		`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,created_at,updated_at) VALUES('app-policy',?, 'app','owner/repo','["git:pull"]','short_token',90,0,0)`,
		deviceID); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	setProviderTestCredential(t, plane, "app", string(credential))
	if err := plane.Shutdown(context.Background()); err != nil {
		t.Fatalf("control plane shutdown: %v", err)
	}
	t.Log("SEEDED: githubapp provider + short_token git:pull policy + envelope-encrypted App private key")

	// Real credential-helper invocation: stdin is the Git credential protocol.
	// The helper MUST print the short token to stdout because Git consumes it;
	// the receipt below therefore logs a redacted shape, never the raw value.
	input := "protocol=https\nhost=" + providerHost + "\npath=owner/repo.git\n\n"
	helperOut, helperCode := runRedacted(root, input, clientExe, appToken, append(append([]string{}, clientArgs...), "git-helper", "get")...)
	if helperCode != 0 {
		t.Fatalf("git-helper get exit=%d", helperCode)
	}
	// The receipt is redacted, so assert the protocol shape and the presence of
	// the redaction marker (which proves the issued token was actually printed
	// for Git before it was scrubbed from the log).
	if !strings.Contains(helperOut, "username=x-access-token") ||
		!strings.Contains(helperOut, "password="+shortTokenRedaction) {
		t.Fatalf("helper output missing Git credential protocol fields: %s", helperOut)
	}
	if apiHits.Load() != 1 {
		t.Fatalf("installation-token requests=%d, want 1", apiHits.Load())
	}

	// Server-side proof: encrypted handle persisted before the response, plus
	// the issuance audit row written in the same transaction.
	db, err = sqlite.Open(context.Background(), cfg.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var credentialID string
	var handle []byte
	if err := db.QueryRow(`SELECT id,handle_ciphertext FROM active_credentials WHERE provider_id='app'`).Scan(&credentialID, &handle); err != nil {
		t.Fatalf("active_credentials row: %v", err)
	}
	var auditRows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action='credential.issued' AND decision='ALLOW'`).Scan(&auditRows); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	t.Logf("EVIDENCE: installation_token_requests=%d credential_id_present=true handle_ciphertext_nonempty=%t issuance_audit_rows=%d server_log_leaked_token=%t",
		apiHits.Load(), len(handle) > 0, auditRows, strings.Contains(logs.String(), appToken))
	if credentialID == "" || len(handle) == 0 || auditRows < 1 {
		t.Fatal("short token was not persisted as an encrypted, audited credential")
	}
	if strings.Contains(logs.String(), appToken) {
		t.Fatal("server log leaked the issued short token")
	}

	// store/erase must stay no-ops and must not reach the upstream again.
	for _, action := range []string{"store", "erase"} {
		if _, code := run(root, "protocol=https\nhost="+providerHost+"\npath=owner/repo.git\nusername=x-access-token\npassword=synthetic\n\n", clientExe, append(append([]string{}, clientArgs...), "git-helper", action)...); code != 0 {
			t.Fatalf("git-helper %s exit=%d", action, code)
		}
	}
	if apiHits.Load() != 1 {
		t.Fatalf("store/erase contacted upstream: requests=%d", apiHits.Load())
	}
	t.Logf("RESULT: real git-helper obtained a short token end to end; store/erase no-op; revocations observed=%d", revokeHits.Load())
}

// runRedacted executes a command like run but replaces every occurrence of the
// given secret before logging, so receipts stay free of credential material.
func runRedacted(cwd, stdin, name, secret string, args ...string) (string, int) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = cwd
	cmd.Stdin = strings.NewReader(stdin)
	var captured cliReceiptBuffer
	cmd.Stdout = &captured
	cmd.Stderr = &captured
	err := cmd.Run()
	code := 0
	if err != nil {
		code = -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
	}
	raw := captured.String()
	if secret != "" {
		raw = strings.ReplaceAll(raw, secret, shortTokenRedaction)
	}
	return raw, code
}
