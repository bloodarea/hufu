// Integration test precautions: use real Git with an isolated HOME, synthetic
// credentials, and the Smart HTTP fixture; assert config integrity, explicit
// pull/push authorization, redacted audit data, streaming, and session cleanup.
package gitexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
	"github.com/bloodarea/hufu/internal/testutil"
)

func TestRealGitClonePushPermissionsAndCleanup(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git executable is unavailable")
	}
	bare := filepath.Join(t.TempDir(), "repo.git")
	runGitTest(t, "", "init", "--bare", bare)
	runGitTest(t, bare, "symbolic-ref", "HEAD", "refs/heads/main")
	source := filepath.Join(t.TempDir(), "source")
	runGitTest(t, "", "init", source)
	runGitTest(t, source, "config", "user.name", "Hufu Fixture")
	runGitTest(t, source, "config", "user.email", "fixture@example.invalid")
	if err := os.WriteFile(filepath.Join(source, "README.md"), []byte("initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, source, "add", "README.md")
	runGitTest(t, source, "commit", "-m", "initial")
	runGitTest(t, source, "remote", "add", "origin", bare)
	runGitTest(t, source, "push", "origin", "HEAD:refs/heads/main")

	upstream, err := testutil.NewGitSmartHTTPServer(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	if err := upstream.AddRepository("owner", "repo", bare); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	globalConfig := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(globalConfig, []byte("[user]\n\tname = caller\n\temail = caller@example.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeGlobal := fileSHA256(t, globalConfig)
	oldHome, hadHome := os.LookupEnv("HOME")
	oldUserProfile, hadUserProfile := os.LookupEnv("USERPROFILE")
	_ = os.Setenv("HOME", home)
	_ = os.Setenv("USERPROFILE", home)
	defer func() {
		if hadHome {
			_ = os.Setenv("HOME", oldHome)
		} else {
			_ = os.Unsetenv("HOME")
		}
		if hadUserProfile {
			_ = os.Setenv("USERPROFILE", oldUserProfile)
		} else {
			_ = os.Unsetenv("USERPROFILE")
		}
	}()

	var auditMu sync.Mutex
	var audits []AuditEvent
	const pat = "server-side-pat-must-not-leak"
	session, err := NewSession(SessionConfig{ForwarderConfig: ForwarderConfig{
		UpstreamURL: upstream.URL(), Provider: "provider", LocalCap: "local-capability-for-test-0123456789",
		UpstreamPAT: pat, Permissions: Permissions{Pull: true},
		Audit: func(event AuditEvent) { auditMu.Lock(); audits = append(audits, event); auditMu.Unlock() },
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	configPath := session.Environment.ConfigPath
	credentialPath := session.Environment.CredentialPath
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	credentialData, err := os.ReadFile(credentialPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(configData, []byte(pat)) || bytes.Contains(credentialData, []byte(pat)) || !bytes.Contains(credentialData, []byte(session.Forwarder.LocalCap())) || !bytes.Contains(configData, []byte("127.0.0.1")) {
		t.Fatal("temporary Git config/credentials leaked PAT or omitted loopback capability")
	}

	configProbe := exec.Command("git", "config", "--get-urlmatch", "credential", session.Forwarder.LocalURL()+"owner/repo.git")
	configProbe.Env = session.Environment.Env()
	configOutput, configErr := configProbe.CombinedOutput()
	t.Logf("credential config: %s err=%v", configOutput, configErr)
	probeInput := strings.Join([]string{"protocol=http", "host=" + session.Forwarder.Addr(), "path=p/provider/owner/repo.git", "", ""}, "\n")
	credentialProbe := exec.Command("git", "credential", "fill")
	credentialProbe.Env = session.Environment.Env()
	credentialProbe.Stdin = strings.NewReader(probeInput)
	probeOutput, probeErr := credentialProbe.CombinedOutput()
	if probeErr != nil || !bytes.Contains(probeOutput, []byte(session.Forwarder.LocalCap())) {
		t.Fatalf("Git credential store probe failed: output=%q error=%v", probeOutput, probeErr)
	}

	cloneDir := filepath.Join(t.TempDir(), "clone")
	cloneURL := upstream.URL() + "/owner/repo.git"
	cloneResult, err := session.RunGit(t.Context(), "", "clone", cloneURL, cloneDir)
	t.Logf("REAL git clone: command=%q exit=%d output=%q", "git clone "+cloneURL+" "+cloneDir, cloneResult.ExitCode, append(cloneResult.Stdout, cloneResult.Stderr...))
	if err != nil {
		t.Fatalf("git clone failed: %v", err)
	}
	worktreeConfig := filepath.Join(cloneDir, ".git", "config")
	runGitTest(t, cloneDir, "config", "user.name", "Hufu Fixture")
	runGitTest(t, cloneDir, "config", "user.email", "fixture@example.invalid")
	beforeWorktree := fileSHA256(t, worktreeConfig)

	if err := os.WriteFile(filepath.Join(cloneDir, "pull-only.txt"), []byte("pull-only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, cloneDir, "add", "pull-only.txt")
	runGitTest(t, cloneDir, "commit", "-m", "pull-only")
	denied, deniedErr := session.RunGit(t.Context(), cloneDir, "push", "origin", "HEAD:refs/heads/main")
	deniedOutput := append(append([]byte(nil), denied.Stdout...), denied.Stderr...)
	t.Logf("REAL git push (pull-only): command=%q exit=%d output=%q", "git push origin HEAD:refs/heads/main", denied.ExitCode, deniedOutput)
	if deniedErr == nil || denied.ExitCode == 0 || !bytes.Contains(deniedOutput, []byte("403")) || !bytes.Contains(deniedOutput, []byte("DENY")) {
		t.Fatalf("pull-only push result output=%q exit=%d err=%v; want HTTP 403 DENY", deniedOutput, denied.ExitCode, deniedErr)
	}

	session.Forwarder.SetPermissions(Permissions{Pull: true, Push: true})
	allowed, allowedErr := session.RunGit(t.Context(), cloneDir, "push", "origin", "HEAD:refs/heads/main")
	allowedOutput := append(append([]byte(nil), allowed.Stdout...), allowed.Stderr...)
	t.Logf("REAL git push (granted): command=%q exit=%d output=%q", "git push origin HEAD:refs/heads/main", allowed.ExitCode, allowedOutput)
	if allowedErr != nil || allowed.ExitCode != 0 {
		t.Fatalf("push after grant output=%q exit=%d err=%v", allowedOutput, allowed.ExitCode, allowedErr)
	}

	large := make([]byte, 6<<20)
	if _, err := rand.Read(large); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cloneDir, "large.bin"), large, 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, cloneDir, "add", "large.bin")
	runGitTest(t, cloneDir, "commit", "-m", "large push")
	largePush, err := session.RunGit(t.Context(), cloneDir, "push", "origin", "HEAD:refs/heads/main")
	largeOutput := append(append([]byte(nil), largePush.Stdout...), largePush.Stderr...)
	t.Logf("REAL git push (6 MiB streaming): command=%q exit=%d output=%q", "git push origin HEAD:refs/heads/main", largePush.ExitCode, largeOutput)
	if err != nil || largePush.ExitCode != 0 {
		t.Fatalf("large push output=%q exit=%d err=%v", largeOutput, largePush.ExitCode, err)
	}
	if got := fileSHA256(t, globalConfig); got != beforeGlobal {
		t.Fatalf("~/.gitconfig changed: before=%s after=%s", beforeGlobal, got)
	}
	if got := fileSHA256(t, worktreeConfig); got != beforeWorktree {
		t.Fatalf("worktree .git/config changed: before=%s after=%s", beforeWorktree, got)
	}

	auditMu.Lock()
	capturedAudits := append([]AuditEvent(nil), audits...)
	auditMu.Unlock()
	var sawDenied, sawLarge bool
	for _, event := range capturedAudits {
		if strings.Contains(event.Reason, pat) || strings.Contains(strings.ToLower(event.Reason), "authorization") {
			t.Fatalf("audit reason leaked credential/header: %q", event.Reason)
		}
		if event.Action == resource.GitPush && event.StatusCode == http.StatusForbidden && event.Reason == "DENY" {
			sawDenied = true
		}
		if event.Action == resource.GitPush && event.StatusCode >= 200 && event.StatusCode < 300 && event.BytesIn >= 5<<20 {
			sawLarge = true
			if event.BytesOut <= 0 || event.LatencyMS <= 0 {
				t.Fatalf("large push audit lacks bytes_out/latency_ms: %+v", event)
			}
			t.Logf("streaming audit: bytes_in=%d bytes_out=%d latency_ms=%.3f reason=%s auth_redacted=true", event.BytesIn, event.BytesOut, event.LatencyMS, event.Reason)
		}
		if event.StatusCode >= 200 && event.StatusCode < 300 && event.Latency <= 0 {
			t.Errorf("successful audit has no latency: %+v", event)
		}
	}
	if !sawDenied {
		t.Fatal("audit did not record 403 DENY for pull-only push")
	}
	if !sawLarge {
		t.Fatalf("audit did not observe >=5 MiB streamed push: %+v", capturedAudits)
	}

	listenerAddr := session.Forwarder.Addr()
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configPath, credentialPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("temporary config cleanup for %s: %v", filepath.Base(path), err)
		}
	}
	connection, err := net.DialTimeout("tcp", listenerAddr, 200*time.Millisecond)
	if err == nil {
		_ = connection.Close()
		t.Fatal("loopback listener remained open after session close")
	}
	afterGlobal := fileSHA256(t, globalConfig)
	afterWorktree := fileSHA256(t, worktreeConfig)
	if afterGlobal != beforeGlobal || afterWorktree != beforeWorktree {
		t.Fatal("caller config changed during session cleanup")
	}
	t.Logf("cleanup check: config_removed=true credential_removed=true loopback_closed=true ~/.gitconfig_sha256_before=%s after=%s worktree_config_sha256_before=%s after=%s", beforeGlobal, afterGlobal, beforeWorktree, afterWorktree)
}

func runGitTest(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = dir
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("fixture git %v output=%q: %v", args, output, err)
	}
	return output
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func TestEnvironmentRejectsCredentialBearingUpstreamURL(t *testing.T) {
	if _, err := NewEnvironment(RewriteConfig{UpstreamURL: "http://user:pat@example.invalid", LocalURL: "http://127.0.0.1:1234/p/p/", LocalCap: "local-capability-for-test-0123456789"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("credential-bearing upstream URL error=%v, want ErrInvalidConfig", err)
	}
}

func TestForwarderRequiresLocalCapability(t *testing.T) {
	forwarder, err := NewForwarder(ForwarderConfig{UpstreamURL: "http://127.0.0.1:9", Provider: "provider", LocalCap: "local-capability-for-test-0123456789", Permissions: Permissions{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer forwarder.Close()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, forwarder.LocalURL()+"owner/repo.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing local cap status=%d, want 401", response.StatusCode)
	}
}
