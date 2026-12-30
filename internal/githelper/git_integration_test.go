// 注意事项：真实 Git 仅连接本地 TLS 桩；helper 子进程只在内存持有设备私钥和短票。
// 测试专用注册端点只传公有证书；不写用户 Git 配置，不访问外网。
package githelper

import (
	"context"
	"crypto/subtle"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/testutil"
)

// TestGitHelperSubprocess is the real executable invoked by Git's helper hook.
// It uses the production Helper/RPCClient and real TLS/yamux Control Streams.
func TestGitHelperSubprocess(t *testing.T) {
	if os.Getenv("HUFU_TEST_HELPER_CHILD") != "1" {
		return
	}
	action := os.Args[len(os.Args)-1]
	ctx, cancel := context.WithTimeout(context.Background(), HelperTimeout)
	defer cancel()
	helper := &Helper{}
	if action == "get" {
		fixture := &rpcHarness{address: os.Getenv("HUFU_TEST_TUNNEL"), pin: os.Getenv("HUFU_TEST_SERVER_PIN"), registerURL: os.Getenv("HUFU_TEST_REGISTRATION")}
		session, err := fixture.connect(ctx)
		if err != nil {
			os.Exit(11)
		}
		helper.Requester = &RPCClient{Session: session}
		err = helper.Run(ctx, action, os.Stdin, os.Stdout)
		session.Close()
		if err != nil {
			os.Exit(12)
		}
		os.Exit(0)
	}
	if helper.Run(ctx, action, os.Stdin, os.Stdout) != nil {
		os.Exit(13)
	}
	os.Exit(0)
}

type byteCounterWriter struct {
	http.ResponseWriter
	count *atomic.Int64
}

func (w byteCounterWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.count.Add(int64(n))
	return n, err
}

type byteCounterReader struct {
	io.Reader
	count *atomic.Int64
}

func (r byteCounterReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.count.Add(int64(n))
	return n, err
}
func TestAcceptance5_RealGitClonePushDirectProxyBytesZero(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("real Git is required for direct clone/push acceptance")
	}
	env := newEnv(t, nil)
	rpc := startRPC(t, env.issuer)
	// Prove the tunnel proxy counter is live before using it as negative evidence.
	probeSession, err := rpc.connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	probe, err := probeSession.OpenProxy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	probe.SetDeadline(time.Now().Add(time.Second))
	if _, err := probe.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(probe, reply); err != nil {
		t.Fatal(err)
	}
	probe.Close()
	probeSession.Close()
	if rpc.proxyBytes.Load() != 5 {
		t.Fatal("proxy byte counter did not observe positive control")
	}
	rpc.proxyBytes.Store(0)

	root := t.TempDir()
	gitHome := filepath.Join(root, "home")
	if err := os.MkdirAll(gitHome, 0700); err != nil {
		t.Fatal(err)
	}
	globalConfig := filepath.Join(gitHome, "gitconfig")
	if err := os.WriteFile(globalConfig, nil, 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helperCommand := "!\"" + filepath.ToSlash(executable) + "\" -test.run=TestGitHelperSubprocess --"
	commandEnv := append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+globalConfig, "HOME="+gitHome, "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "HUFU_TEST_HELPER_CHILD=1", "HUFU_TEST_TUNNEL="+rpc.address, "HUFU_TEST_SERVER_PIN="+rpc.pin, "HUFU_TEST_REGISTRATION="+rpc.registerURL)
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		config := []string{"-c", "credential.helper=", "-c", "credential.helper=" + helperCommand, "-c", "credential.useHttpPath=true", "-c", "http.sslVerify=false", "-c", "http.proxy=", "-c", "user.name=Hufu Offline Test", "-c", "user.email=hufu-test@example.invalid"}
		cmd := exec.CommandContext(ctx, "git", append(config, args...)...)
		cmd.Env = commandEnv
		output, err := cmd.CombinedOutput()
		if err != nil {
			safe := strings.ReplaceAll(string(output), env.token, "[REDACTED]")
			t.Fatalf("local git %s failed: %v\n%s", args[0], err, safe)
		}
		return string(output)
	}
	bare := filepath.Join(root, "remote.git")
	seed := filepath.Join(root, "seed")
	clone := filepath.Join(root, "clone")
	run("init", "--bare", "--initial-branch=main", bare)
	run("init", "--initial-branch=main", seed)
	if err := os.WriteFile(filepath.Join(seed, "README.md"), []byte("offline seed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("-C", seed, "add", "README.md")
	run("-C", seed, "commit", "-m", "seed")
	run("-C", seed, "push", bare, "main")
	gitServer, err := testutil.NewGitSmartHTTPServer(bare)
	if err != nil {
		t.Fatal(err)
	}
	defer gitServer.Close()
	var upstreamIn, upstreamOut, authenticated atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "x-access-token" || subtle.ConstantTimeCompare([]byte(password), []byte(env.token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="offline-git"`)
			w.WriteHeader(401)
			return
		}
		authenticated.Add(1)
		r.Body = io.NopCloser(byteCounterReader{Reader: r.Body, count: &upstreamIn})
		gitServer.ServeHTTP(byteCounterWriter{ResponseWriter: w, count: &upstreamOut}, r)
	}))
	defer upstream.Close()
	env.issuer.options.Authorizer = authorizerFunc(func(_ context.Context, deviceID string, q Query) (Grant, error) {
		if deviceID != "device-1" || q.Host != strings.TrimPrefix(upstream.URL, "https://") || q.Path != "owner/repo.git" {
			return Grant{}, ErrDenied
		}
		return env.grant, nil
	})
	run("clone", upstream.URL+"/owner/repo.git", clone)
	content, err := os.ReadFile(filepath.Join(clone, "README.md"))
	if err != nil || string(content) != "offline seed\n" {
		t.Fatal("clone did not fetch seed content")
	}
	if err := os.WriteFile(filepath.Join(clone, "from-helper.txt"), []byte("pushed through direct upstream\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("-C", clone, "add", "from-helper.txt")
	run("-C", clone, "commit", "-m", "direct helper push")
	run("-C", clone, "push", "origin", "main")
	if got := run("--git-dir", bare, "show", "main:from-helper.txt"); got != "pushed through direct upstream\n" {
		t.Fatal("push did not update remote content")
	}
	var issued int
	if err := env.db.QueryRow(`SELECT count(*) FROM active_credentials WHERE credential_type='short_token' AND revoke_supported=1`).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	if issued < 2 || authenticated.Load() < 2 || upstreamIn.Load() == 0 || upstreamOut.Load() == 0 {
		t.Fatalf("direct path did not execute: issued=%d authenticated=%d in=%d out=%d", issued, authenticated.Load(), upstreamIn.Load(), upstreamOut.Load())
	}
	if rpc.proxyBytes.Load() != 0 {
		t.Fatalf("Git payload crossed hufud Proxy Streams: %d", rpc.proxyBytes.Load())
	}
	t.Logf("real git clone + push PASS; helper-issued encrypted records=%d; direct upstream bytes in=%d out=%d; hufud proxy bytes=0 (counter positive control=5)", issued, upstreamIn.Load(), upstreamOut.Load())
}
