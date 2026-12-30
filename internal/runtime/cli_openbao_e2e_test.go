// Opt-in CLI test with an actual OpenBao binary. The disposable dev instance
// is TLS-protected on loopback and never stores credentials outside t.TempDir.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type openBaoSSHFixture struct {
	url, ca, root, token string
	product              string
	client               *http.Client
}

func openActualOpenBaoSSH(t *testing.T, dir string) *openBaoSSHFixture {
	t.Helper()
	program := os.Getenv("HUFU_OPENBAO_E2E_BIN")
	product, envKey := "OpenBao", "BAO_DEV_ROOT_TOKEN_ID"
	if program == "" {
		program = os.Getenv("HUFU_VAULT_E2E_BIN")
		product, envKey = "HashiCorp Vault", "VAULT_DEV_ROOT_TOKEN_ID"
	}
	if program == "" {
		return nil
	}
	if !filepath.IsAbs(program) {
		t.Fatal("HUFU_OPENBAO_E2E_BIN or HUFU_VAULT_E2E_BIN must be a verified absolute executable path")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	home := filepath.Join(dir, "openbao")
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	root := hex.EncodeToString(buf)
	cmd := exec.CommandContext(t.Context(), program, "server", "-dev", "-dev-tls", "-dev-no-store-token",
		"-dev-listen-address", addr, "-dev-tls-cert-dir", home)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, envKey + "=" + root}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal("start disposable OpenBao:", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	f := &openBaoSSHFixture{url: "https://" + addr, ca: filepath.Join(home, "vault-ca.pem"), root: root, product: product}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		cert, err := os.ReadFile(f.ca)
		if err == nil {
			ca := x509.NewCertPool()
			if ca.AppendCertsFromPEM(cert) {
				f.client = &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12}},
					CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				if status, _ := f.request(t.Context(), "GET", "/v1/sys/health", nil, ""); status == 200 {
					break
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if f.client == nil {
		t.Fatal("disposable OpenBao TLS endpoint did not become ready")
	}
	for _, frame := range []struct {
		path string
		body map[string]any
	}{
		{"/v1/sys/mounts/ssh", map[string]any{"type": "ssh", "config": map[string]string{"default_lease_ttl": "2m", "max_lease_ttl": "2m"}}},
		{"/v1/ssh/roles/fixture", map[string]any{"key_type": "otp", "default_user": "hufu-fixture", "cidr_list": "192.0.2.0/24", "port": 22}},
		{"/v1/sys/policies/acl/hufu-fixture", map[string]any{"policy": "path \"ssh/creds/fixture\" { capabilities = [\"update\"] }\npath \"sys/leases/revoke\" { capabilities = [\"update\"] }"}},
	} {
		if code, _ := f.request(t.Context(), "POST", frame.path, frame.body, root); code != 200 && code != 204 {
			t.Fatalf("OpenBao setup %s: HTTP %d", frame.path, code)
		}
	}
	code, raw := f.request(t.Context(), "POST", "/v1/auth/token/create", map[string]any{"policies": []string{"hufu-fixture"}, "ttl": "10m", "no_default_policy": true}, root)
	var auth struct {
		Auth struct {
			Token string `json:"client_token"`
		}
	}
	if code != 200 || json.Unmarshal(raw, &auth) != nil || auth.Auth.Token == "" {
		t.Fatal("did not provision a scoped OpenBao test token")
	}
	f.token = auth.Auth.Token
	return f
}

func (f *openBaoSSHFixture) request(ctx context.Context, method, path string, values map[string]any, token string) (int, []byte) {
	var body io.Reader
	if values != nil {
		raw, _ := json.Marshal(values)
		body = bytes.NewReader(raw)
	}
	q, err := http.NewRequestWithContext(ctx, method, f.url+path, body)
	if err != nil {
		return 0, nil
	}
	if token != "" {
		q.Header.Set("X-Vault-Token", token)
	}
	if body != nil {
		q.Header.Set("Content-Type", "application/json")
	}
	res, err := f.client.Do(q)
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 32<<10))
	return res.StatusCode, raw
}

func exerciseActualOpenBaoSSH(t *testing.T, f *openBaoSSHFixture, db *sql.DB, dir, deviceID string, env []string, run func(...string) string) {
	t.Helper()
	if f == nil {
		return
	}
	const provider = "actual-openbao"
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES(?,?,'vaultdyn',?,'{"mount":"ssh","role":"fixture","engine":"ssh","ssh_target_ip":"192.0.2.7"}',0,0)`, provider, provider, f.url); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, provider, f.token, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('actual-openbao-policy',?,?,'fixture','["vault:lease_issue","vault:lease_revoke"]','vault_lease',0,0)`, deviceID, provider); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "openbao-ssh-credential.json")
	receipt := run("lease", "issue", "--provider", provider, "--out", out, "--json")
	var got struct {
		ID       string `json:"credential_id"`
		Username string `json:"username"`
		Token    string `json:"token"`
	}
	raw, err := os.ReadFile(out)
	if err != nil || json.Unmarshal(raw, &got) != nil || got.ID == "" || got.Username != "hufu-fixture" || got.Token == "" || strings.Contains(receipt, got.Token) || strings.Contains(string(raw), f.token) {
		t.Fatal("expected an owner-only SSH OTP receipt, not a Vault token")
	}
	if strings.TrimSpace(run("lease", "revoke", "--provider", provider, "--credential", got.ID)) != "revoked" {
		t.Fatal("OpenBao revoke not confirmed")
	}
	status, _ := f.request(t.Context(), "POST", "/v1/ssh/verify", map[string]any{"otp": got.Token}, "")
	if status < 400 || status > 499 {
		t.Fatalf("revoked OpenBao OTP should be rejected by original engine (HTTP %d)", status)
	}
	t.Logf("Real %s: native Hufu CLI obtained an SSH OTP and synchronous revoke made it unusable", f.product)
}
