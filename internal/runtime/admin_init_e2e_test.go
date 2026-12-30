// admin_init_e2e_test.go opt-in drives the real bootstrap command end to end:
// build the binary, run `hufud admin init` against a fresh data directory, then
// authenticate with the printed TOTP seed through the real login handler.
package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TestRealCLIAdminInitThenLogin proves a brand-new deployment becomes usable
// without any manual database surgery, which is the whole point of the command.
func TestRealCLIAdminInitThenLogin(t *testing.T) {
	if os.Getenv("HUFU_RUN_CLI_E2E") != "1" {
		t.Skip("opt in with HUFU_RUN_CLI_E2E=1; builds and runs real binaries")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	const kek = "b7Zx0lSvV3hQ2mQpYq1cQ6oQyJ0m9w0k4tJ0mQ2qY8k="
	const passphrase = "synthetic-identity-passphrase"
	env := os.Environ()[:0]
	for _, v := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(v), "HUFU_") {
			env = append(env, v)
		}
	}
	env = append(env,
		"HUFU_KEK="+kek,
		"HUFU_DATA_DIR="+filepath.Join(dir, "data"),
		"HUFU_IDENTITY_FILE="+filepath.Join(dir, "srv.identity"),
		"HUFU_IDENTITY_PASSPHRASE="+passphrase,
	)
	serverExe := filepath.Join(dir, "hufud.exe")
	tags := "nogui"
	if os.Getenv("HUFU_CLI_E2E_HEADLESS") == "1" {
		tags = "nogui,purego"
	}
	build := exec.Command("go", "build", "-tags", tags, "-o", serverExe, "./cmd/hufud")
	build.Dir = root
	build.Env = env
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build hufud: %v %s", err, out)
	}

	const password = "synthetic-bootstrap-password"
	initCmd := exec.Command(serverExe, "admin", "init", "--username", "admin", "--require-totp")
	initCmd.Env = env
	initCmd.Stdin = strings.NewReader(password + "\n")
	out, err := initCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("admin init: %v %s", err, out)
	}
	seedMatch := regexp.MustCompile(`seed[^:]*: ([A-Z2-7]{20,})`).FindStringSubmatch(string(out))
	if len(seedMatch) != 2 {
		t.Fatalf("init did not print a TOTP seed: %s", out)
	}
	seed := seedMatch[1]
	if strings.Contains(string(out), password) {
		t.Fatal("admin init echoed the password")
	}
	t.Logf("COMMAND: hufud admin init --username admin -> administrator created, seed_len=%d (seed withheld from this receipt)", len(seed))

	// Read the persisted account through the same store layer the server uses.
	db, err := sqlite.Open(context.Background(), filepath.Join(dir, "data", "hufu.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	var hash string
	var ciphertext, nonce []byte
	var kekVersion int64
	if err := db.QueryRow(`SELECT password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version FROM admin_auth WHERE username='admin'`).Scan(&hash, &ciphertext, &nonce, &kekVersion); err != nil {
		t.Fatalf("read account: %v", err)
	}
	_ = db.Close()
	if !strings.HasPrefix(hash, "$argon2id$") || len(nonce) != 12 || len(ciphertext) == 0 {
		t.Fatalf("provisioned account has an unusable shape: hash=%q nonce=%d ciphertext=%d", hash[:min(10, len(hash))], len(nonce), len(ciphertext))
	}

	raw, err := base64.StdEncoding.DecodeString(kek)
	if err != nil || len(raw) != secret.KEKSize {
		t.Fatalf("synthetic KEK length %d", len(raw))
	}
	code, err := totp.GenerateCodeCustom(seed, time.Now(), totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatalf("derive TOTP: %v", err)
	}

	// Start the real service so the login handler runs with production wiring.
	cfg := Config{
		DataDir:            filepath.Join(dir, "data"),
		DatabasePath:       filepath.Join(dir, "data", "hufu.db"),
		AdminAddr:          "127.0.0.1:0",
		TunnelAddr:         "127.0.0.1:0",
		KeyProvider:        testKeys{key: raw},
		IdentityStore:      &testIdentityStore{},
		IdentityFilePath:   filepath.Join(dir, "srv.identity"),
		IdentityPassphrase: []byte(passphrase),
		Logger:             log.New(io.Discard, "", 0),
		DrainTimeout:       2 * time.Second,
	}
	service, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open runtime: %v", err)
	}
	defer func() {
		if err := service.Shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	}()
	if err := service.Start(t.Context()); err != nil {
		t.Fatalf("start runtime: %v", err)
	}
	handler, err := service.adminHandler(service.AdminURL())
	if err != nil {
		t.Fatalf("admin handler: %v", err)
	}

	// CSRF bootstrap, then login with the password plus the TOTP derived from the
	// seed the bootstrap command printed.
	csrfRec := httptest.NewRecorder()
	csrfReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/csrf", nil)
	csrfReq.Host = strings.TrimPrefix(service.AdminURL(), "https://")
	handler.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusNoContent {
		t.Fatalf("csrf status=%d", csrfRec.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range csrfRec.Result().Cookies() {
		if strings.Contains(strings.ToLower(c.Name), "csrf") {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatalf("no CSRF cookie issued: %v", csrfRec.Result().Cookies())
	}
	body, _ := json.Marshal(map[string]string{"username": "admin", "password": password, "totp": code})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(string(body)))
	loginReq.Host = strings.TrimPrefix(service.AdminURL(), "https://")
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Origin", service.AdminURL())
	loginReq.Header.Set("X-CSRF-Token", csrfCookie.Value)
	loginReq.AddCookie(csrfCookie)
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	// Login answers 204 No Content by contract; a 200 here would be a regression.
	if loginRec.Code != http.StatusNoContent {
		t.Fatalf("login status=%d body=%s, want 204", loginRec.Code, loginRec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if strings.Contains(strings.ToLower(c.Name), "session") {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatalf("login issued no session cookie: %v", loginRec.Result().Cookies())
	}
	protectedReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	protectedReq.Host = loginReq.Host
	protectedReq.AddCookie(sessionCookie)
	protectedRec := httptest.NewRecorder()
	handler.ServeHTTP(protectedRec, protectedReq)
	if protectedRec.Code != http.StatusOK {
		t.Fatalf("authenticated overview status=%d body=%s", protectedRec.Code, protectedRec.Body.String())
	}
	t.Logf("EVIDENCE: fresh dir -> admin init -> password+TOTP login 204 -> authenticated overview 200; argon2id_hash=%t totp_envelope=%d bytes",
		strings.HasPrefix(hash, "$argon2id$"), len(ciphertext))
}
