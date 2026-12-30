// Bridge tests exercise the real npm CLI path, managed-scope enforcement, nil-body handling, and signal shutdown; the end-to-end case requires npm on PATH and uses temporary files only.
package bridge

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
)

const (
	managedName = "@managed/bridge-fixture"
	version     = "1.0.0"
)

type forwarderFunc func(context.Context, string, *http.Request) (*http.Response, error)

func (f forwarderFunc) Forward(ctx context.Context, provider string, req *http.Request) (*http.Response, error) {
	return f(ctx, provider, req)
}

type testForwarder struct {
	baseURL string
	client  *http.Client
}

func (f *testForwarder) Forward(ctx context.Context, provider string, req *http.Request) (*http.Response, error) {
	if provider != "provider-1" || req.Header.Get("Authorization") != "" || req.Header.Get("Proxy-Authorization") != "" {
		return nil, fmt.Errorf("unexpected provider or local credential on forwarded request")
	}
	upstreamURL := strings.TrimRight(f.baseURL, "/") + req.URL.EscapedPath()
	if req.URL.RawQuery != "" {
		upstreamURL += "?" + req.URL.RawQuery
	}
	forwardReq, err := http.NewRequestWithContext(ctx, req.Method, upstreamURL, req.Body)
	if err != nil {
		return nil, err
	}
	forwardReq.Header = req.Header.Clone()
	forwardReq.ContentLength = req.ContentLength
	return f.client.Do(forwardReq)
}

func TestNPMRealCLIEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("npm"); err != nil {
		t.Fatalf("npm required for real CLI verification: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	archive := makePackageTarball(t, managedName)
	var upstreamBase atomic.Value
	upstreamBase.Store("")
	var upstreamRequests atomic.Uint64
	var upstreamPublishRequests atomic.Uint64
	var publishAllowed atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		if r.Method == http.MethodPut {
			upstreamPublishRequests.Add(1)
			var pkg struct {
				Name        string
				Versions    map[string]json.RawMessage
				Attachments map[string]struct{ Data string } `json:"_attachments"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&pkg); err != nil || pkg.Name != managedName || len(pkg.Versions["1.0.1"]) == 0 || len(pkg.Attachments) != 1 {
				http.Error(w, "invalid fixture publication", http.StatusBadRequest)
				return
			}
			for _, attachment := range pkg.Attachments {
				if attachment.Data == "" {
					http.Error(w, "missing package archive", http.StatusBadRequest)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		serveFixtureRegistry(w, r, managedName, archive, func() string { return upstreamBase.Load().(string) })
	}))
	defer upstream.Close()

	forwarder := &testForwarder{baseURL: upstream.URL, client: upstream.Client()}
	b, err := New(Config{
		ProviderID: "provider-1",
		Scope:      "@managed",
		TempDir:    t.TempDir(),
		Forwarder:  forwarder,
		Authorizer: AuthorizeFunc(func(_ context.Context, provider string, _ resource.Resource, action resource.Action) bool {
			return provider == "provider-1" && (action == resource.NPMInstall || (action == resource.NPMPublish && publishAllowed.Load()))
		}),
	})
	if err != nil {
		t.Fatalf("create bridge: %v", err)
	}
	tempConfig := b.NPMConfigPath()
	bridgeEndpoint := b.RegistryURL() + "/p/provider-1"
	upstreamBase.Store(bridgeEndpoint)
	defer b.Close()

	// This independent local registry represents npm's unmodified default
	// registry. A package from an unmanaged scope must be resolved directly.
	var directRequests atomic.Uint64
	unmanagedName := "@unmanaged/direct-fixture"
	directArchive := makePackageTarball(t, unmanagedName)
	var directBase string
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directRequests.Add(1)
		serveFixtureRegistry(w, r, unmanagedName, directArchive, func() string { return directBase })
	}))
	directBase = direct.URL
	defer direct.Close()

	content, err := os.ReadFile(tempConfig)
	if err != nil {
		t.Fatalf("read generated npmrc: %v", err)
	}
	port := strings.TrimPrefix(b.RegistryURL(), "http://127.0.0.1:")
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "@managed:registry=http://127.0.0.1:"+port+"/p/provider-1/" {
		t.Fatal("npmrc did not contain exactly the managed scope mapping")
	}
	capPrefix := "//127.0.0.1:" + port + "/p/provider-1/:_authToken="
	if !strings.HasPrefix(lines[1], capPrefix) || strings.Contains(string(content), "fake-upstream-token-must-not-appear") {
		t.Fatalf("npmrc auth entry is malformed or contains an upstream credential marker")
	}
	localCap, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(lines[1], capPrefix))
	if err != nil || len(localCap) != 32 {
		t.Fatalf("local capability must decode to 32 bytes (length=%d, err=%v)", len(localCap), err)
	}
	clear(localCap)
	if err := verifyNPMRCPermissions(tempConfig); err != nil {
		t.Fatalf("temporary npmrc permissions are not private: %v", err)
	}
	t.Logf("temporary npmrc permission evidence: %s", npmrcPermissionEvidence())

	globalConfig := filepath.Join(mustUserHome(t), ".npmrc")
	beforeGlobal := snapshotFile(t, globalConfig)
	project := t.TempDir()
	cache := filepath.Join(t.TempDir(), "npm-cache")
	writeFixtureProject(t, project, "bridge-test-project")
	env := b.CommandEnv(os.Environ())
	if countUserConfigVars(env) != 1 {
		t.Fatalf("NPM_CONFIG_USERCONFIG was not uniquely injected into child environment")
	}

	configOutput, configCode := runNPM(t, ctx, project, env, "config", "get", "userconfig")
	if configCode != 0 || !strings.EqualFold(strings.TrimSpace(configOutput), tempConfig) {
		t.Fatalf("npm did not use the temporary userconfig (exit %d): %s", configCode, configOutput)
	}

	installManaged := []string{"install", "--no-audit", "--ignore-scripts", "--cache", cache, "--registry", direct.URL, managedName}
	managedOutput, managedCode := runNPM(t, ctx, project, env, installManaged...)
	if managedCode != 0 {
		t.Fatalf("managed npm install failed with exit %d: %s", managedCode, managedOutput)
	}
	if _, err := os.Stat(filepath.Join(project, "node_modules", "@managed", "bridge-fixture", "package.json")); err != nil {
		t.Fatalf("managed package not installed: %v", err)
	}
	statsAfterManaged := b.Stats()
	if statsAfterManaged.Forwarded == 0 || upstreamRequests.Load() == 0 {
		t.Fatalf("managed install did not cross bridge and upstream: bridge=%+v upstream=%d", statsAfterManaged, upstreamRequests.Load())
	}

	beforeUnmanaged := b.Stats()
	installUnmanaged := []string{"install", "--no-audit", "--ignore-scripts", "--cache", cache, "--registry", direct.URL, unmanagedName}
	unmanagedOutput, unmanagedCode := runNPM(t, ctx, project, env, installUnmanaged...)
	if unmanagedCode != 0 {
		t.Fatalf("unmanaged npm install failed with exit %d: %s", unmanagedCode, unmanagedOutput)
	}
	if _, err := os.Stat(filepath.Join(project, "node_modules", "@unmanaged", "direct-fixture", "package.json")); err != nil {
		t.Fatalf("unmanaged package not installed: %v", err)
	}
	if after := b.Stats(); after.Requests != beforeUnmanaged.Requests || after.Forwarded != beforeUnmanaged.Forwarded {
		t.Fatalf("unmanaged scope unexpectedly traversed bridge: before=%+v after=%+v", beforeUnmanaged, after)
	}
	if directRequests.Load() == 0 {
		t.Fatal("unmanaged scope did not reach the direct default registry")
	}

	writePublishFixture(t, project, managedName)
	beforePublish := b.Stats()
	beforeUpstreamPublishes := upstreamPublishRequests.Load()
	publishArgs := []string{"publish", project, "--ignore-scripts", "--cache", cache, "--registry", direct.URL}
	publishOutput, publishCode := runNPM(t, ctx, project, env, publishArgs...)
	if publishCode == 0 || !strings.Contains(strings.ToLower(publishOutput), "403") {
		t.Fatalf("unauthorized npm publish was not rejected with 403 (exit %d): %s", publishCode, publishOutput)
	}
	if after := b.Stats(); after.Requests <= beforePublish.Requests || after.Denied <= beforePublish.Denied {
		t.Fatalf("publish denial was not observed at the bridge: before=%+v after=%+v", beforePublish, after)
	}
	if afterPublishes := upstreamPublishRequests.Load(); afterPublishes != beforeUpstreamPublishes {
		t.Fatalf("unauthorized publish touched upstream: before=%d after=%d", beforeUpstreamPublishes, afterPublishes)
	}

	// An explicit publish grant is independent from install; only a valid
	// native npm package write acknowledged by the local upstream counts.
	publishAllowed.Store(true)
	allowedOutput, allowedCode := runNPM(t, ctx, project, env, publishArgs...)
	if allowedCode != 0 || upstreamPublishRequests.Load() != beforeUpstreamPublishes+1 {
		t.Fatalf("explicitly authorized fixture publish did not complete (exit %d): %s", allowedCode, allowedOutput)
	}
	for _, output := range []string{configOutput, managedOutput, unmanagedOutput, publishOutput, allowedOutput} {
		if strings.Contains(output, "fake-upstream-token-must-not-appear") {
			t.Fatal("npm output contained an upstream credential marker")
		}
	}
	if strings.Contains(string(content), "fake-upstream-token-must-not-appear") {
		t.Fatal("temporary npmrc contained an upstream credential marker")
	}
	if afterGlobal := snapshotFile(t, globalConfig); afterGlobal != beforeGlobal {
		t.Fatalf("global ~/.npmrc changed: before=%+v after=%+v", beforeGlobal, afterGlobal)
	} else {
		t.Logf("global ~/.npmrc unchanged: exists=%t sha256=%x", afterGlobal.exists, afterGlobal.sha256)
	}

	listenerAddr := b.listener.Addr().String()
	if err := b.Close(); err != nil {
		t.Fatalf("close bridge: %v", err)
	}
	if _, err := os.Stat(tempConfig); !os.IsNotExist(err) {
		t.Fatalf("temporary npmrc still exists after close: err=%v", err)
	}
	zeroToken := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	zeroRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	zeroRequest.Header.Set("Authorization", "Bearer "+zeroToken)
	if b.hasCapability(zeroRequest) {
		t.Fatal("closed bridge accepted a zeroed capability")
	}
	conn, err := net.DialTimeout("tcp", listenerAddr, 150*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("loopback port %s still accepts connections after close", listenerAddr)
	}
	for _, value := range b.cap {
		if value != 0 {
			t.Fatal("local capability was not zeroed after close")
		}
	}
	t.Logf("cleanup verified: npmrc absent, listener %s refused connection, capability zeroed", listenerAddr)
}

func TestSignalClosesBridge(t *testing.T) {
	b, err := New(Config{ProviderID: "provider-1", Scope: "@managed", TempDir: t.TempDir(), Forwarder: &testForwarder{}})
	if err != nil {
		t.Fatal(err)
	}
	path := b.NPMConfigPath()
	listenerAddr := b.listener.Addr().String()
	signals := make(chan os.Signal, 1)
	stop := b.WatchSignals(context.Background(), signals)
	signals <- os.Interrupt
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("signal did not remove temporary npmrc: %v", err)
	}
	conn, err := net.DialTimeout("tcp", listenerAddr, 150*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("signal did not close listener %s", listenerAddr)
	}
}

func TestManagedScopeAndNilBodyGuards(t *testing.T) {
	var forwarded atomic.Uint64
	b, err := New(Config{
		ProviderID: "provider-1",
		Scope:      "@managed",
		TempDir:    t.TempDir(),
		Forwarder: forwarderFunc(func(_ context.Context, _ string, _ *http.Request) (*http.Response, error) {
			forwarded.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: nil}, nil
		}),
		Authorizer: AuthorizeFunc(func(context.Context, string, resource.Resource, resource.Action) bool { return true }),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	capability := base64.RawURLEncoding.EncodeToString(b.cap[:])
	makeRequest := func(path string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Authorization", "Bearer "+capability)
		return req
	}

	unmanaged := httptest.NewRecorder()
	b.ServeHTTP(unmanaged, makeRequest("/p/provider-1/@unmanaged/pkg"))
	if unmanaged.Code != http.StatusForbidden || forwarded.Load() != 0 {
		t.Fatalf("unmanaged scope was not rejected locally: status=%d forwarded=%d", unmanaged.Code, forwarded.Load())
	}

	managed := httptest.NewRecorder()
	b.ServeHTTP(managed, makeRequest("/p/provider-1/@managed/pkg"))
	if managed.Code != http.StatusOK || forwarded.Load() != 1 {
		t.Fatalf("nil response body was not handled safely: status=%d forwarded=%d", managed.Code, forwarded.Load())
	}
}

func runNPM(t *testing.T, ctx context.Context, dir string, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "npm", args...)
	cmd.Dir = dir
	cmd.Env = append([]string(nil), env...)
	output, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		code = 1
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		}
	}
	t.Logf("真实 npm 命令原文: npm %s\n完整输出:\n%s\n退出码: %d", strings.Join(args, " "), string(output), code)
	return string(output), code
}

func makePackageTarball(t *testing.T, name string) []byte {
	t.Helper()
	manifest, err := json.Marshal(map[string]string{"name": name, "version": version, "main": "index.js"})
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	tarw := tar.NewWriter(gz)
	files := map[string][]byte{"package/package.json": manifest, "package/index.js": []byte("module.exports = 'bridge fixture';\n")}
	for path, body := range files {
		if err := tarw.WriteHeader(&tar.Header{Name: path, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func serveFixtureRegistry(w http.ResponseWriter, r *http.Request, name string, archive []byte, baseURL func() string) {
	if strings.HasSuffix(r.URL.Path, ".tgz") {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(archive)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	digest := sha1.Sum(archive)
	base := strings.TrimRight(baseURL(), "/")
	packagePath := "/" + name
	packument := map[string]any{
		"name":      name,
		"dist-tags": map[string]string{"latest": version},
		"versions": map[string]any{version: map[string]any{
			"name":    name,
			"version": version,
			"main":    "index.js",
			"dist": map[string]string{
				"tarball": base + packagePath + "/-/bridge-fixture-" + version + ".tgz",
				"shasum":  fmt.Sprintf("%x", digest),
			},
		}},
	}
	body, err := json.Marshal(packument)
	if err != nil {
		http.Error(w, "internal registry error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.npm.install-v1+json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeFixtureProject(t *testing.T, dir, name string) {
	t.Helper()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]string{"name": name, "version": "1.0.0", "private": "true"})
}

func writePublishFixture(t *testing.T, dir, name string) {
	t.Helper()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]string{"name": name, "version": "1.0.1", "main": "index.js"})
	if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte("module.exports = 'publish fixture';\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeJSON(t *testing.T, path string, value any) {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

type fileSnapshot struct {
	exists bool
	sha256 [32]byte
}

func snapshotFile(t *testing.T, path string) fileSnapshot {
	t.Helper()
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return fileSnapshot{}
	}
	if err != nil {
		t.Fatal(err)
	}
	return fileSnapshot{exists: true, sha256: sha256.Sum256(body)}
}

func mustUserHome(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	return home
}

func countUserConfigVars(env []string) int {
	count := 0
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(key, "NPM_CONFIG_USERCONFIG") {
			count++
		}
	}
	return count
}
