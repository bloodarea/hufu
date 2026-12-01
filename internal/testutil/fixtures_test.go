// 注意事项：测试仅使用运行时生成的密钥和本地环回服务；不会读取或写入真实凭据。
package testutil

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/secret"
)

func TestCertificateChainCanBeVerified(t *testing.T) {
	chain, err := GenerateCertificateChain("fixture-device", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(chain.CACertificate)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(chain.CACertificate)
	if _, err := chain.DeviceCertificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("certificate chain verification: %v", err)
	}
	if len(chain.Certificates) != 2 || !strings.HasPrefix(chain.SPKIFingerprint, "sha256:") {
		t.Fatalf("unexpected chain/fingerprint: chain=%d fingerprint=%q", len(chain.Certificates), chain.SPKIFingerprint)
	}
	if _, ok := chain.Signer.Public().(ed25519.PublicKey); !ok {
		t.Fatalf("device signer is %T, want Ed25519", chain.Signer.Public())
	}
	t.Log("certificate chain verified; runtime Ed25519 signer and SPKI fingerprint available")
}

func TestKeyFixtureAndDeterministicReader(t *testing.T) {
	first, err := NewKeyFixture(7, NewDeterministicReader([]byte("repeatable seed")))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewKeyFixture(7, NewDeterministicReader([]byte("repeatable seed")))
	if err != nil {
		t.Fatal(err)
	}
	if string(first.KEK()) != string(second.KEK()) || string(first.DEK()) != string(second.DEK()) {
		t.Fatal("same deterministic seed produced different key fixture")
	}
	aad, err := secret.NewAAD(secret.TableProviders, "record-a", "provider-a", "token", first.Version())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := secret.Encrypt(context.Background(), first, aad, []byte("offline test payload"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := secret.Decrypt(context.Background(), first, aad, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "offline test payload" {
		t.Fatalf("unexpected plaintext: %q", plain)
	}
	t.Log("random KEK/DEK and deterministic source work with secret.NewAAD envelope encryption")
}

func TestGitSmartHTTPCloneAndPush(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git executable unavailable")
	}
	root := t.TempDir()
	bare := filepath.Join(root, "acme", "project.git")
	if err := os.MkdirAll(filepath.Dir(bare), 0o700); err != nil {
		t.Fatal(err)
	}
	gitRun(t, git, root, "init", "--bare", bare)
	gitRun(t, git, bare, "config", "http.receivepack", "true")

	source := filepath.Join(root, "source")
	if err := os.MkdirAll(source, 0o700); err != nil {
		t.Fatal(err)
	}
	gitRun(t, git, source, "init")
	gitRun(t, git, source, "config", "user.name", "Fixture Test")
	gitRun(t, git, source, "config", "user.email", "fixture@example.invalid")
	if err := os.WriteFile(filepath.Join(source, "README.md"), []byte("offline git fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, git, source, "add", "README.md")
	gitRun(t, git, source, "commit", "-m", "seed")
	gitRun(t, git, source, "push", bare, "HEAD:refs/heads/main")
	gitRun(t, git, bare, "symbolic-ref", "HEAD", "refs/heads/main")

	server, err := NewGitSmartHTTPServer(root)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	cloneDir := filepath.Join(root, "clone")
	cloneOutput := gitRun(t, git, root, "clone", server.URL()+"/acme/project.git", cloneDir)
	if !strings.Contains(cloneOutput, "Cloning into") {
		t.Logf("git clone output: %s", strings.TrimSpace(cloneOutput))
	}
	gitRun(t, git, cloneDir, "config", "user.name", "Fixture Test")
	gitRun(t, git, cloneDir, "config", "user.email", "fixture@example.invalid")
	if err := os.WriteFile(filepath.Join(cloneDir, "pushed.txt"), []byte("push path works\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, git, cloneDir, "add", "pushed.txt")
	gitRun(t, git, cloneDir, "commit", "-m", "push")
	pushOutput := gitRun(t, git, cloneDir, "push", "origin", "HEAD:refs/heads/main")
	if !strings.Contains(pushOutput, "main") {
		t.Logf("git push output: %s", strings.TrimSpace(pushOutput))
	}
	if out := gitRun(t, git, bare, "rev-parse", "refs/heads/main"); strings.TrimSpace(out) == "" {
		t.Fatal("pushed main ref missing")
	}
	t.Logf("real git clone and push completed against %s", server.URL())
}

func gitRun(t *testing.T, git, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command(git, args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, output)
	}
	return string(output)
}

func TestNpmRegistryInstallWithRealNpm(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm executable unavailable")
	}
	registry, err := NewNpmRegistryServer(NpmPackage{
		Name: "hufu-fixture", Version: "1.2.3",
		PackageJSON: map[string]any{"description": "offline fixture"},
		Files:       map[string][]byte{"index.js": []byte("module.exports = 'fixture';\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	root := t.TempDir()
	cache := filepath.Join(root, "npm-cache")
	cmd := exec.Command(npm, "install", "hufu-fixture@1.2.3", "--prefix", root,
		"--registry", registry.URL(), "--ignore-scripts", "--no-audit", "--no-fund",
		"--cache", cache, "--fetch-retries=0", "--fetch-timeout=15000")
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("npm install failed: %v\n%s", err, output)
	}
	installed := filepath.Join(root, "node_modules", "hufu-fixture", "package.json")
	if _, err := os.Stat(installed); err != nil {
		t.Fatalf("npm did not install package: %v\n%s", err, output)
	}
	t.Logf("real npm install succeeded from loopback registry: %s", strings.TrimSpace(string(output)))
}

func TestGitHubAppRSAKeyPEMParses(t *testing.T) {
	fixture, err := NewTestGitHubAppRSAKey()
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(fixture.PEM)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatal("RSA fixture PEM did not decode cleanly")
	}
	parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse generated test-only RSA private key: %v", err)
	}
	if parsed.N.Cmp(fixture.Signer.N) != 0 {
		t.Fatal("PEM and in-memory RSA keys differ")
	}
	t.Log("dynamic test-only RSA PEM parses successfully")
}
