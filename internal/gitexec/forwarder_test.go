// Forwarding test precautions: use only synthetic credentials and local HTTP
// servers; synchronize streaming assertions with channels, never with sleeps,
// and close all listeners, pipes, and temporary environments on failure.
package gitexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestForwarderStreamsBeforeRequestEOF(t *testing.T) {
	const capability = "synthetic-local-capability-0123456789"
	const pat = "synthetic-server-only-pat"
	firstChunk := make(chan struct{})
	upstreamResult := make(chan int64, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+pat || r.Header.Get("X-Hufu-Local-Cap") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("upstream credentials were not isolated")
		}
		buffer := make([]byte, 32<<10)
		if _, err := io.ReadFull(r.Body, buffer); err != nil {
			t.Errorf("read first streamed chunk: %v", err)
			return
		}
		close(firstChunk)
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			t.Errorf("read remaining stream: %v", err)
			return
		}
		upstreamResult <- n + int64(len(buffer))
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	audits := make(chan AuditEvent, 1)
	forwarder, err := NewForwarder(ForwarderConfig{UpstreamURL: upstream.URL, Provider: "provider", LocalCap: capability, UpstreamPAT: pat, Permissions: Permissions{Push: true}, Audit: func(event AuditEvent) { audits <- event }})
	if err != nil {
		t.Fatal(err)
	}
	defer forwarder.Close()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, forwarder.LocalURL()+"owner/repo.git/git-receive-pack", reader)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Hufu-Local-Cap", capability)
	request.Header.Set("Proxy-Authorization", "synthetic-proxy-secret")
	request.Header.Set("Cookie", "synthetic-cookie-secret")
	request.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	completed := make(chan error, 1)
	go func() {
		response, err := http.DefaultClient.Do(request)
		if err == nil {
			defer response.Body.Close()
			_, err = io.Copy(io.Discard, response.Body)
			if err == nil && response.StatusCode != http.StatusOK {
				err = errors.New("streamed request was rejected")
			}
		}
		completed <- err
	}()
	if _, err := writer.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstChunk:
		t.Log("streaming proof: upstream_received_first_32768_bytes=true client_body_eof=false")
	case <-time.After(5 * time.Second):
		t.Fatal("upstream did not receive data before request EOF; possible whole-body buffering")
	}
	for i := 0; i < 95; i++ {
		if _, err := writer.Write(make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-completed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("streamed request did not complete")
	}
	if n := <-upstreamResult; n != 6<<20 {
		t.Fatalf("upstream received %d bytes, want 6 MiB", n)
	}
	event := <-audits
	serialized, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{capability, pat, "synthetic-proxy-secret", "synthetic-cookie-secret", "Authorization"} {
		if bytes.Contains(serialized, []byte(secret)) {
			t.Fatal("audit contains authentication material")
		}
	}
	if event.BytesIn != 6<<20 || event.BytesOut != 2 || event.LatencyMS <= 0 {
		t.Fatalf("unexpected stream audit: %s", serialized)
	}
	for _, field := range []string{"\"bytes_in\"", "\"bytes_out\"", "\"latency_ms\"", "\"reason\""} {
		if !bytes.Contains(serialized, []byte(field)) {
			t.Fatalf("audit missing %s", field)
		}
	}
	t.Logf("streaming audit JSON: %s", serialized)
}

func TestForwarderRejectsUpstreamRedirect(t *testing.T) {
	unexpected := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unexpected <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer upstream.Close()
	forwarder, err := NewForwarder(ForwarderConfig{UpstreamURL: upstream.URL, Provider: "provider", UpstreamPAT: "synthetic-server-only-pat", Permissions: Permissions{Pull: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer forwarder.Close()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, forwarder.LocalURL()+"owner/repo.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth("hufu", forwarder.LocalCap())
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadGateway || response.Header.Get("Location") != "" {
		t.Fatalf("upstream redirect was not blocked: %d", response.StatusCode)
	}
	select {
	case <-unexpected:
		t.Fatal("forwarder followed a redirect outside its registered origin")
	default:
	}
}

func TestEnvironmentScopesCredentialsToProviderPrefix(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git executable is unavailable")
	}
	environment, err := NewEnvironment(RewriteConfig{UpstreamURL: "https://example.invalid", LocalURL: "http://127.0.0.1:12345/p/provider/", LocalCap: "synthetic-local-capability-0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	defer environment.Cleanup()
	for _, candidate := range []string{"http://127.0.0.1:12345/p/other/owner/repo.git", "http://127.0.0.1:12345/p/provider-other/repo.git", "http://127.0.0.1:12346/p/provider/owner/repo.git", "https://example.invalid/owner/repo.git"} {
		command := exec.Command("git", "config", "--get-urlmatch", "credential.helper", candidate)
		command.Env = environment.Env()
		output, err := command.CombinedOutput()
		if err == nil || len(strings.TrimSpace(string(output))) != 0 {
			t.Fatalf("credential helper escaped provider prefix: candidate=%q output=%q err=%v", candidate, output, err)
		}
	}
}

func TestEnvironmentDropsInheritedConfigInjection(t *testing.T) {
	for _, key := range []string{"git_config_parameters", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"} {
		t.Setenv(key, "synthetic-inherited-config")
	}
	environment, err := NewEnvironment(RewriteConfig{UpstreamURL: "https://example.invalid", LocalURL: "http://127.0.0.1:12345/p/provider/", LocalCap: "synthetic-local-capability-0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	defer environment.Cleanup()
	for _, value := range environment.Env() {
		if strings.Contains(value, "synthetic-inherited-config") {
			t.Fatalf("inherited Git config injection remained in child environment: %s", strings.SplitN(value, "=", 2)[0])
		}
	}
}

func TestEnvironmentRejectsNonLoopbackCredentialDestination(t *testing.T) {
	for _, local := range []string{"http://example.invalid/p/provider/", "http://127.0.0.1/p/provider/", "http://127.0.0.1:12345/"} {
		if _, err := NewEnvironment(RewriteConfig{UpstreamURL: "https://example.invalid", LocalURL: local, LocalCap: "synthetic-local-capability-0123456789"}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("non-loopback/unscoped credential destination %q: %v", local, err)
		}
	}
}
