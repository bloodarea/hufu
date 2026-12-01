// Integration tests exercise real Git URL rewrites through the CLI's C4
// adapter; fixture upstreams hold no production credentials or authorization.
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/testutil"
	"github.com/bloodarea/hufu/internal/tunnel"
)

func TestRealGitCloneThroughCLIAndC4(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git unavailable")
	}
	bare := filepath.Join(t.TempDir(), "repo.git")
	init := exec.Command(git, "init", "--bare", bare)
	if err = init.Run(); err != nil {
		t.Fatal("initialize fixture repository")
	}
	upstream, err := testutil.NewGitSmartHTTPServer(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	if err = upstream.AddRepository("owner", "repo", bare); err != nil {
		t.Fatal(err)
	}
	deps, device := testDependencies(t)
	dir := t.TempDir()
	var forwarded atomic.Int32
	server, pin := testPeer(t, device, nil, func(stream *tunnel.Stream) {
		header, e := protocol.ReadProxyRequest(stream)
		if e != nil {
			return
		}
		if header.ProviderID != "managed" || header.Headers["Authorization"] != nil {
			t.Error("invalid Git proxy metadata")
			return
		}
		length, _ := strconv.ParseInt(http.Header(header.Headers).Get("Content-Length"), 10, 64)
		request, e := http.NewRequestWithContext(t.Context(), header.Method, upstream.URL()+header.NormalizedPath, io.LimitReader(stream, length))
		if e != nil {
			return
		}
		request.ContentLength = length
		request.Header = http.Header(header.Headers)
		response, e := http.DefaultClient.Do(request)
		if e != nil {
			return
		}
		defer response.Body.Close()
		forwarded.Add(1)
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: response.StatusCode, Headers: response.Header})
		_, _ = io.Copy(stream, response.Body)
	})
	enrollTrust(t, deps, dir, server, pin)
	destination := filepath.Join(t.TempDir(), "clone")
	out, stderr, err := executeCLI(deps, "", "--data-dir", dir, "--server", server, "exec", "--provider", "managed", "--upstream", "https://git.example.invalid", "--", git, "clone", "https://git.example.invalid/owner/repo.git", destination)
	if err != nil {
		t.Fatalf("real Git clone failed (diagnostics bytes=%d)", len(out)+len(stderr))
	}
	if _, err = os.Stat(filepath.Join(destination, ".git")); err != nil || forwarded.Load() == 0 {
		t.Fatal("Git clone did not traverse C4")
	}
	t.Log("real git clone: exit=0; URL rewrite, loopback capability, C4 proxy and fixture upstream passed")
}

func TestChunkedProxyBodies(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	received := make(chan bool, 1)
	server, pin := testPeer(t, device, nil, func(stream *tunnel.Stream) {
		header, err := protocol.ReadProxyRequest(stream)
		if err != nil {
			received <- false
			return
		}
		body, err := io.ReadAll(httputil.NewChunkedReader(stream))
		received <- err == nil && string(body) == "streamed upload" && http.Header(header.Headers).Get("Transfer-Encoding") == "chunked"
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: 200, Headers: map[string][]string{"Transfer-Encoding": {"chunked"}}})
		writer := httputil.NewChunkedWriter(stream)
		_, _ = io.WriteString(writer, "streamed response")
		_ = writer.Close()
		_, _ = io.WriteString(stream, "\r\n")
	})
	enrollTrust(t, deps, dir, server, pin)
	cfg := &clientConfig{dataDir: dir, server: server, deps: deps}
	session, err := cfg.connect(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	request, _ := http.NewRequest("POST", "http://unused/@org/pkg", io.NopCloser(strings.NewReader("streamed upload")))
	request.ContentLength = -1
	response, err := (tunnelForwarder{session: session}).Forward(t.Context(), "registry", request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "streamed response" || !<-received {
		t.Fatal("chunked transfer framing failed")
	}
}

func TestStatusConnectedAndSecureStoreUnavailable(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	server, pin := testPeer(t, device, func(request protocol.ControlFrame) protocol.ControlFrame {
		return protocol.ControlFrame{ID: request.ID, Method: request.Method, Payload: []byte(`{"ok":true}`)}
	}, nil)
	enrollTrust(t, deps, dir, server, pin)
	out, _, err := executeCLI(deps, "", "--data-dir", dir, "--server", server, "status", "--connect", "--json")
	if err != nil || !strings.Contains(out, `"connection": "connected"`) {
		t.Fatal("connected status not observed")
	}
	deps.store = &memoryStore{unavailable: true}
	out, _, err = executeCLI(deps, "", "--data-dir", dir, "status", "--json")
	if err != nil || !strings.Contains(out, `"identity": "secure_store_unavailable"`) {
		t.Fatal("secure store unavailable status missing")
	}
}

type adapterForwarder func(context.Context, string, *http.Request) (*http.Response, error)

func (f adapterForwarder) Forward(ctx context.Context, provider string, r *http.Request) (*http.Response, error) {
	return f(ctx, provider, r)
}
func TestGitLoopbackDeniedPushAndTemporaryCredentialCleanup(t *testing.T) {
	var forwarded atomic.Int32
	env, cleanup, err := gitEnvironment(execOptions{provider: "managed", upstream: "https://git.example.invalid"}, adapterForwarder(func(_ context.Context, _ string, r *http.Request) (*http.Response, error) {
		forwarded.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("local capability reached forwarder")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var configPath string
	for _, entry := range env {
		if strings.HasPrefix(entry, "GIT_CONFIG_GLOBAL=") {
			configPath = strings.TrimPrefix(entry, "GIT_CONFIG_GLOBAL=")
		}
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var localURL, credentialPath string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "[url \"") {
			localURL = strings.TrimSuffix(strings.TrimPrefix(line, "[url \""), "\"]")
		}
		if strings.Contains(line, "helper = ") {
			value, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "helper = ")), "\n")
			helper, e := strconv.Unquote(value)
			if e != nil {
				t.Fatal("cannot parse generated credential helper")
			}
			quoted := strings.TrimPrefix(helper, "store --file=")
			credentialPath, e = strconv.Unquote(quoted)
			if e != nil {
				t.Fatal("cannot parse generated credential path")
			}
		}
	}
	credential, err := os.ReadFile(credentialPath)
	if err != nil {
		t.Fatal(err)
	}
	credentialURL, err := http.NewRequest("GET", strings.TrimSpace(string(credential)), nil)
	if err != nil {
		t.Fatal("invalid temporary credential URL")
	}
	user := credentialURL.URL.User.Username()
	password, _ := credentialURL.URL.User.Password()
	for _, test := range []struct {
		path   string
		auth   bool
		status int
	}{{"owner/repo.git/info/refs?service=git-upload-pack", false, 401}, {"owner/repo.git/info/refs?service=git-receive-pack", true, 403}, {"owner/repo.git/info/refs?service=git-upload-pack", true, 200}} {
		req, _ := http.NewRequest("GET", localURL+test.path, nil)
		if test.auth {
			req.SetBasicAuth(user, password)
		}
		response, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal("loopback request failed")
		}
		_ = response.Body.Close()
		if response.StatusCode != test.status {
			t.Fatal("loopback allow-list failed")
		}
	}
	if forwarded.Load() != 1 {
		t.Fatal("denied requests reached C4")
	}
	if err = cleanup(); err != nil {
		t.Fatal("cleanup failed")
	}
	for _, path := range []string{configPath, credentialPath} {
		if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("temporary Git credential/config survived cleanup")
		}
	}
	conn, err := net.DialTimeout("tcp", credentialURL.URL.Host, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("Git listener survived cleanup")
	}
}
