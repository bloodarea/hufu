// Drives the independent hufu serve binary using an isolated, approved
// test identity and the same offline npm fixture as the exec test.
package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func exerciseStandaloneServe(t *testing.T, client, dir string, env, clientArgs []string, hits *atomic.Int64) {
	t.Helper()
	// Native Windows shutdown uses console control events, not POSIX SIGTERM.
	if goruntime.GOOS == "windows" {
		t.Log("standalone serve: POSIX shutdown case skipped")
		return
	}
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := socket.Addr().String()
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	args := append(append([]string{}, clientArgs...), "serve", "--driver", "npm", "--provider", "cli-npm", "--scope", "@ctldisp", "--address", address, "--json")
	cmd := exec.CommandContext(ctx, client, args...)
	cmd.Env, cmd.Dir = env, dir
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_ = cmd.Wait()
		}
	}()
	r := bufio.NewReader(stdout)
	first, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatal("serve did not report its endpoint")
	}
	var info struct {
		Endpoint   string `json:"endpoint"`
		Credential string `json:"credential_file"`
		NpmConfig  string `json:"npm_config"`
	}
	if err := json.Unmarshal(first, &info); err != nil {
		t.Fatal("invalid serve report JSON")
	}
	target, err := url.Parse(info.Endpoint)
	if err != nil || target.Host != address || target.Scheme != "http" {
		t.Fatal("serve did not bind the requested loopback address")
	}
	private, err := os.Stat(info.Credential)
	if err != nil || private.Mode().Perm() != 0o600 {
		t.Fatal("capability file is missing or not owner-only")
	}
	raw, err := os.ReadFile(info.Credential)
	if err != nil {
		t.Fatal("cannot read test capability")
	}
	defer clear(raw)
	capability := strings.TrimSpace(string(raw))
	if capability == "" || strings.Contains(string(first), capability) {
		t.Fatal("missing capability or capability present in JSON")
	}

	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	hc := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(method, auth string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(info.Endpoint, "/")+"/@ctldisp%2fpkg", nil)
		if err != nil {
			t.Fatal("invalid fixture request")
		}
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal("standalone serve request failed")
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatal("cannot read fixture response")
		}
		return resp.StatusCode, data
	}
	before := hits.Load()
	status, _ := fetch(http.MethodGet, "")
	if status != http.StatusUnauthorized || hits.Load() != before {
		t.Fatal("bridge let an unauthenticated request reach its fixture")
	}
	status, body := fetch(http.MethodGet, capability)
	if status != http.StatusOK || !strings.Contains(string(body), `"1.0.0"`) || hits.Load() != before+1 {
		t.Fatal("authenticated fixture package read failed")
	}
	status, _ = fetch(http.MethodPut, capability)
	if status != http.StatusForbidden || hits.Load() != before+1 {
		t.Fatal("default read-only bridge forwarded a write")
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	trail, err := io.ReadAll(r)
	if err != nil || strings.TrimSpace(string(trail)) != "" {
		t.Fatal("serve --json emitted extra stdout")
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatal("serve did not stop cleanly")
	}
	for _, f := range []string{info.Credential, info.NpmConfig} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatal("serve left a temporary credential/config behind")
		}
	}
	if connection, err := net.DialTimeout("tcp4", address, 100*time.Millisecond); err == nil {
		_ = connection.Close()
		t.Fatal("serve listener stayed open")
	}
	t.Log("STANDALONE SERVE E2E PASS: chosen loopback port; authenticated npm read; read-only; clean JSON and cleanup")
}
