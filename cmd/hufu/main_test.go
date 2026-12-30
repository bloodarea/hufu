// CLI tests use generated identities and ephemeral pinned TLS peers only.
// Credential values are random in memory and never included in failure output.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/githelper"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/tunnel"
)

type memoryStore struct {
	mu          sync.Mutex
	value       []byte
	gets, sets  int
	unavailable bool
}

func (s *memoryStore) Get(string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if s.unavailable {
		return nil, identity.ErrSecureStoreUnavailable
	}
	if len(s.value) == 0 {
		return nil, identity.ErrNotFound
	}
	return bytes.Clone(s.value), nil
}
func (s *memoryStore) Set(_ string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sets++
	if s.unavailable {
		return identity.ErrSecureStoreUnavailable
	}
	s.value = bytes.Clone(value)
	return nil
}
func testDevice(t *testing.T) *identity.Device {
	t.Helper()
	device, err := identity.GenerateDevice("cli-test", time.Hour)
	if err != nil {
		t.Fatal("generate device")
	}
	return device
}
func testDependencies(t *testing.T) (clientDependencies, *identity.Device) {
	t.Helper()
	device := testDevice(t)
	store := &memoryStore{}
	if _, err := identity.SaveDevice(store, clientIdentityAccount, device, nil); err != nil {
		t.Fatal("save device")
	}
	return clientDependencies{store: store, dial: tunnel.DialTLS}, device
}
func executeCLI(deps clientDependencies, input string, args ...string) (string, string, error) {
	root := newRootWithDependencies(deps)
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(input))
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

func TestEveryCommandHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"trust", "--help"}, {"trust", "add", "--help"}, {"bind", "--help"}, {"exec", "--help"}, {"status", "--help"}, {"git-helper", "--help"}, {"lease", "--help"}, {"lease", "issue", "--help"}, {"lease", "revoke", "--help"}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			out, _, err := executeCLI(defaultDependencies(), "", args...)
			if err != nil || !strings.Contains(out, "Usage:") {
				t.Fatal("help unavailable")
			}
		})
	}
}
func TestTrustRotationAndStatusJSON(t *testing.T) {
	deps, _ := testDependencies(t)
	dir := t.TempDir()
	server := "127.0.0.1:19443"
	first := "sha256:" + strings.Repeat("a", 64)
	second := "sha256:" + strings.Repeat("b", 64)
	for _, pin := range []string{first, second, second} {
		out, _, err := executeCLI(deps, "", "--data-dir", dir, "trust", "add", "--server", server, "--pin", pin, "--json")
		if err != nil || !json.Valid([]byte(out)) {
			t.Fatal("trust add failed")
		}
	}
	out, _, err := executeCLI(deps, "", "--data-dir", dir, "status", "--server", server, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var status statusReport
	if json.Unmarshal([]byte(out), &status) != nil || !status.Trusted || status.Connection != "not_connected" || status.Identity != "present" || status.Fingerprint == "" {
		t.Fatal("invalid status report")
	}
	pins := status.TrustedPins[server]
	if pins.Primary != first || len(pins.Rotation) != 1 || pins.Rotation[0] != second {
		t.Fatal("rotation pins missing")
	}
	out, _, err = executeCLI(deps, "", "--data-dir", dir, "status", "--json")
	if err != nil || !strings.Contains(out, first) || !strings.Contains(out, second) {
		t.Fatal("status without endpoint must list trusted pins")
	}
	for _, word := range []string{"private_key", "password=", "token\":", "KEK"} {
		if strings.Contains(out, word) {
			t.Fatal("status leaked secret fields")
		}
	}
}
func TestTrustRejectsInvalidInputWithoutEcho(t *testing.T) {
	deps, _ := testDependencies(t)
	_, _, err := executeCLI(deps, "", "--data-dir", t.TempDir(), "trust", "add", "--server", "bad:server", "--pin", "sensitive-user-value")
	if err == nil || strings.Contains(err.Error(), "sensitive-user-value") {
		t.Fatal("invalid trust input handling")
	}
}

// testPeer exercises the real TLS 1.3, pinned SPKI, yamux and C4 frame stack.
func testPeer(t *testing.T, device *identity.Device, control func(protocol.ControlFrame) protocol.ControlFrame, proxy func(*tunnel.Stream)) (string, string) {
	t.Helper()
	serverDevice := testDevice(t)
	serial := big.NewInt(time.Now().UnixNano())
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "cli-peer"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, serverDevice.Public(), serverDevice)
	if err != nil {
		t.Fatal("create server cert")
	}
	pool := x509.NewCertPool()
	clientCert, _ := x509.ParseCertificate(device.CertificateDER())
	pool.AddCert(clientCert)
	config, err := tunnel.ServerTLSConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: serverDevice}, pool)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var sessionsMu sync.Mutex
	var sessions []*tunnel.Session
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, e := listener.Accept()
			if e != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, e := tunnel.AcceptTLS(ctx, raw, config)
				if e != nil {
					return
				}
				session, e := tunnel.NewServerSession(conn, tunnel.SessionOptions{})
				if e != nil {
					_ = conn.Close()
					return
				}
				sessionsMu.Lock()
				sessions = append(sessions, session)
				sessionsMu.Unlock()
				defer session.Close()
				var serve sync.WaitGroup
				serve.Add(2)
				go func() {
					defer serve.Done()
					for {
						stream, e := session.AcceptControl(ctx)
						if e != nil {
							return
						}
						request, e := protocol.ReadControlFrame(stream)
						if e == nil && control != nil {
							_ = protocol.WriteControlFrame(stream, control(request))
						}
						_ = stream.Close()
					}
				}()
				go func() {
					defer serve.Done()
					for {
						stream, e := session.AcceptProxy(ctx)
						if e != nil {
							return
						}
						if proxy != nil {
							proxy(stream)
						}
						_ = stream.Close()
					}
				}()
				serve.Wait()
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		sessionsMu.Lock()
		for _, session := range sessions {
			_ = session.Close()
		}
		sessionsMu.Unlock()
		wg.Wait()
	})
	pin, _ := identity.SPKIFingerprint(serverDevice.Public())
	return listener.Addr().String(), pin
}
func enrollTrust(t *testing.T, deps clientDependencies, dir, server, pin string) {
	t.Helper()
	if _, _, err := executeCLI(deps, "", "--data-dir", dir, "trust", "add", "--server", server, "--pin", pin); err != nil {
		t.Fatal(err)
	}
}
func TestBindC4ChallengeProofAndCode(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	proof := make(chan bool, 1)
	server, pin := testPeer(t, device, func(request protocol.ControlFrame) protocol.ControlFrame {
		response := protocol.ControlFrame{ID: request.ID, Method: request.Method}
		var phase struct {
			Phase string `json:"phase"`
		}
		_ = json.Unmarshal(request.Payload, &phase)
		if request.Method != "BindRequest" {
			response.Error = protocol.ErrPermissionDenied
			return response
		}
		if phase.Phase == "challenge" {
			response.Payload, _ = json.Marshal(struct {
				Challenge []byte `json:"challenge"`
			}{nonce})
			return response
		}
		var payload bind.Payload
		err := json.Unmarshal(request.Payload, &payload)
		fp, _ := device.Fingerprint()
		valid := err == nil && payload.Fingerprint == fp && bytes.Equal(payload.Challenge, nonce) && ed25519.Verify(device.Public().(ed25519.PublicKey), nonce, payload.Signature) && bytes.Equal(payload.PubkeyEd25519, device.Public().(ed25519.PublicKey)) && payload.Hostname != "" && payload.OS == runtime.GOOS && payload.Arch == runtime.GOARCH
		proof <- valid
		response.Payload = json.RawMessage(`{"code":"01234567"}`)
		return response
	}, nil)
	enrollTrust(t, deps, dir, server, pin)
	out, _, err := executeCLI(deps, "", "--data-dir", dir, "--server", server, "bind")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "01234567") || !strings.Contains(out, "请在服务端执行 hufud admin device approve") {
		t.Fatal("missing approval instructions")
	}
	if !<-proof {
		t.Fatal("invalid device proof")
	}
	out, _, err = executeCLI(deps, "", "--data-dir", dir, "--server", server, "status", "--connect", "--json")
	if err != nil || !json.Valid([]byte(out)) {
		t.Fatal("status probe JSON failed")
	}
}
func TestBindGeneratesAndSecurelySavesIdentity(t *testing.T) {
	store := &memoryStore{}
	cfg := &clientConfig{deps: clientDependencies{store: store}}
	device, err := cfg.loadDevice(true)
	if err != nil || device == nil || store.sets != 1 {
		t.Fatal("device generation not persisted")
	}
	again, err := cfg.loadDevice(true)
	if err != nil || store.sets != 1 {
		t.Fatal("identity replaced")
	}
	first, _ := device.Fingerprint()
	second, _ := again.Fingerprint()
	if first != second {
		t.Fatal("identity changed")
	}
	store.unavailable = true
	if _, err = cfg.loadDevice(true); err == nil || !strings.Contains(err.Error(), "已拒绝静默降级") {
		t.Fatal("secure store failure must stop")
	}
}
func TestBindConnectionErrorAndUntrustedServer(t *testing.T) {
	deps, _ := testDependencies(t)
	dir := t.TempDir()
	deps.dial = func(context.Context, string, *identity.Device, *tunnel.TrustStore, tunnel.ClientOptions) (*tls.Conn, error) {
		return nil, errors.New("sensitive-network-error")
	}
	enrollTrust(t, deps, dir, "127.0.0.1:1", "sha256:"+strings.Repeat("c", 64))
	_, _, err := executeCLI(deps, "", "--data-dir", dir, "--server", "127.0.0.1:1", "bind")
	if err == nil || !strings.Contains(err.Error(), "cannot connect") || strings.Contains(err.Error(), "sensitive-network-error") {
		t.Fatal("unsafe or missing connection error")
	}
	_, _, err = executeCLI(deps, "", "--data-dir", dir, "--server", "127.0.0.1:2", "bind")
	if err == nil || !strings.Contains(err.Error(), "trust add") {
		t.Fatal("untrusted endpoint accepted")
	}
}
func TestUnknownControlErrorIsRedacted(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	server, pin := testPeer(t, device, func(r protocol.ControlFrame) protocol.ControlFrame {
		return protocol.ControlFrame{ID: r.ID, Method: r.Method, Error: protocol.ErrorCode("REMOTE-SECRET-MARKER")}
	}, nil)
	enrollTrust(t, deps, dir, server, pin)
	out, stderr, err := executeCLI(deps, "", "--data-dir", dir, "--server", server, "bind")
	if err == nil || strings.Contains(out+stderr+err.Error(), "REMOTE-SECRET-MARKER") {
		t.Fatal("remote error not safely rejected")
	}
}
func TestGitHelperNoOpsAndInvalidInput(t *testing.T) {
	store := &memoryStore{unavailable: true}
	deps := clientDependencies{store: store}
	for _, action := range []string{"store", "erase"} {
		out, _, err := executeCLI(deps, "password=discard-this\n\n", "git-helper", action)
		if err != nil || out != "" || store.gets != 0 {
			t.Fatal("helper no-op accessed credentials")
		}
	}
	_, _, err := executeCLI(deps, "protocol=https\nhost=example.org\npath=team/repo\n\n", "git-helper", "get")
	if !errors.Is(err, githelper.ErrDenied) {
		t.Fatal("get should fail safely without server")
	}
}
func TestGitHelperC4Get(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	var tokenBytes [24]byte
	_, _ = rand.Read(tokenBytes[:])
	token := hex.EncodeToString(tokenBytes[:])
	queries := make(chan githelper.Query, 1)
	server, pin := testPeer(t, device, func(r protocol.ControlFrame) protocol.ControlFrame {
		response := protocol.ControlFrame{ID: r.ID, Method: r.Method}
		var query githelper.Query
		_ = json.Unmarshal(r.Payload, &query)
		queries <- query
		response.Payload, _ = json.Marshal(map[string]any{"token": token, "credential_id": "ephemeral-test", "expires_at": time.Now().Add(time.Minute), "upstream_expires_at": time.Now().Add(2 * time.Minute)})
		return response
	}, nil)
	enrollTrust(t, deps, dir, server, pin)
	out, stderr, err := executeCLI(deps, "protocol=https\nhost=github.com\npath=team/repo.git\n\n", "--data-dir", dir, "--server", server, "git-helper", "get")
	if err != nil || stderr != "" || out != "username=x-access-token\npassword="+token+"\n\n" {
		t.Fatal("credential protocol failed")
	}
	query := <-queries
	if query.Host != "github.com" || query.Path != "team/repo.git" {
		t.Fatal("incorrect routing query")
	}
}

func TestProxyStreamingStripsCredentials(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	received := make(chan bool, 1)
	server, pin := testPeer(t, device, nil, func(stream *tunnel.Stream) {
		header, err := protocol.ReadProxyRequest(stream)
		if err != nil {
			received <- false
			return
		}
		body := make([]byte, 7)
		_, err = io.ReadFull(stream, body)
		received <- err == nil && string(body) == "payload" && header.ProviderID == "registry" && header.NormalizedPath == "/@org/pkg?write=true" && len(header.Headers["Authorization"]) == 0 && len(header.Headers["Cookie"]) == 0
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: 200, Headers: map[string][]string{"Content-Length": {"8"}}})
		_, _ = io.WriteString(stream, "response")
	})
	enrollTrust(t, deps, dir, server, pin)
	cfg := &clientConfig{dataDir: dir, server: server, deps: deps}
	session, err := cfg.connect(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	req, _ := http.NewRequest("PUT", "http://unused/@org/pkg?write=true", strings.NewReader("payload"))
	req.Header.Set("Authorization", "Bearer local-only")
	req.Header.Set("Cookie", "private-local")
	response, err := (tunnelForwarder{session: session}).Forward(t.Context(), "registry", req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(data) != "response" || !<-received {
		t.Fatal("proxy stream failed")
	}
}

// TestExecChild is launched from a copied test executable named npm or git.
// It observes the real child's scoped environment without requiring npm/network.
func TestExecChild(t *testing.T) {
	if os.Getenv("HUFU_EXEC_CHILD") != "1" {
		return
	}
	mode := os.Getenv("HUFU_EXEC_MODE")
	path := os.Getenv("NPM_CONFIG_USERCONFIG")
	if mode == "git" {
		path = os.Getenv("GIT_CONFIG_GLOBAL")
	}
	if path == "" {
		os.Exit(31)
	}
	if _, err := os.Stat(path); err != nil {
		os.Exit(32)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		os.Exit(34)
	}
	localURL := ""
	localCap := ""
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "@org:registry=") {
			localURL = strings.TrimPrefix(line, "@org:registry=")
		}
		if _, value, ok := strings.Cut(line, ":_authToken="); ok {
			localCap = strings.TrimSpace(value)
		}
		if strings.HasPrefix(line, "[url \"") {
			localURL = strings.TrimSuffix(strings.TrimPrefix(line, "[url \""), "\"]")
		}
	}
	if mode == "npm" {
		request, _ := http.NewRequest("GET", localURL+"@org/pkg", nil)
		request.Header.Set("Authorization", "Bearer "+localCap)
		response, e := (&http.Client{Timeout: 5 * time.Second}).Do(request)
		if e != nil {
			os.Exit(35)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			os.Exit(36)
		}
	}
	report, _ := json.Marshal(struct{ Path, URL string }{path, localURL})
	if err := os.WriteFile(os.Getenv("HUFU_EXEC_REPORT"), report, 0600); err != nil {
		os.Exit(33)
	}
	fmt.Fprint(os.Stdout, "child stdout")
	fmt.Fprint(os.Stderr, "child stderr")
	if mode == "exit" {
		os.Exit(7)
	}
	if mode == "cancel" {
		for {
			time.Sleep(time.Second)
		}
	}
	os.Exit(0)
}
func childExecutable(t *testing.T, name string) string {
	t.Helper()
	source, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), name)
	if runtime.GOOS == "windows" {
		dest += ".exe"
	}
	input, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(output, input)
	_ = output.Close()
	if err != nil {
		t.Fatal(err)
	}
	return dest
}
func TestExecSubprocessEnvironmentExitAndCleanup(t *testing.T) {
	for _, mode := range []string{"npm", "git", "exit", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			deps, device := testDependencies(t)
			dir := t.TempDir()
			server, pin := testPeer(t, device, nil, func(stream *tunnel.Stream) {
				header, e := protocol.ReadProxyRequest(stream)
				if e != nil {
					return
				}
				if header.ProviderID != "managed" || header.NormalizedPath != "/@org/pkg" || len(header.Headers["Authorization"]) != 0 {
					t.Error("npm bridge forwarded unsafe metadata")
				}
				_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: 200, Headers: map[string][]string{"Content-Length": {"2"}}})
				_, _ = io.WriteString(stream, "{}")
			})
			enrollTrust(t, deps, dir, server, pin)
			name := "npm"
			if mode == "git" {
				name = "git"
			}
			binary := childExecutable(t, name)
			report := filepath.Join(t.TempDir(), "report")
			t.Setenv("HUFU_EXEC_CHILD", "1")
			t.Setenv("HUFU_EXEC_MODE", mode)
			t.Setenv("HUFU_EXEC_REPORT", report)
			root := newRootWithDependencies(deps)
			var out, stderr bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&stderr)
			args := []string{"--data-dir", dir, "--server", server, "exec", "--provider", "managed", "--scope", "@org", "--upstream", "https://git.example.org", "--", binary, "-test.run=^TestExecChild$"}
			root.SetArgs(args)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root.SetContext(ctx)
			if mode == "cancel" {
				go func() {
					deadline := time.NewTimer(10 * time.Second)
					defer deadline.Stop()
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-ticker.C:
							if _, e := os.Stat(report); e == nil {
								cancel()
								return
							}
						case <-deadline.C:
							cancel()
							return
						case <-ctx.Done():
							return
						}
					}
				}()
			}
			err := root.Execute()
			if mode == "exit" || mode == "cancel" {
				var child *childExitError
				expected := 7
				if mode == "cancel" {
					expected = 130
				}
				if !errors.As(err, &child) || child.code != expected {
					t.Fatal("child exit code not forwarded")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if out.String() != "child stdout" || stderr.String() != "child stderr" {
				t.Fatal("child output not forwarded")
			}
			data, e := os.ReadFile(report)
			if e != nil {
				t.Fatal("child did not receive temporary config")
			}
			var observation struct{ Path, URL string }
			if json.Unmarshal(data, &observation) != nil {
				t.Fatal("invalid child lifecycle receipt")
			}
			if _, e = os.Stat(observation.Path); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("temporary config not cleaned")
			}
			parsed, e := url.Parse(observation.URL)
			if e != nil || parsed.Host == "" {
				t.Fatal("missing loopback lifecycle receipt")
			}
			connection, e := net.DialTimeout("tcp", parsed.Host, 200*time.Millisecond)
			if e == nil {
				_ = connection.Close()
				t.Fatal("loopback listener survived child exit")
			}
		})
	}
}
