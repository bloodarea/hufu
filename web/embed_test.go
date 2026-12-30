//go:build !hufu_external_web

// Console bundle verification uses the real embedded FS and a random-port HTTP server.
// This does not verify the hufud runtime mount or production API implementation.
package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEmbeddedBundleHTTP(t *testing.T) {
	s := httptest.NewServer(http.FileServer(http.FS(FS())))
	defer s.Close()
	for _, path := range []string{"/", "/assets/app.css", "/assets/plain-settings.css", "/assets/hufu-mark.svg", "/assets/app.js", "/assets/layout.js", "/assets/api.js"} {
		t.Run(path, func(t *testing.T) {
			r, err := http.Get(s.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			if r.StatusCode != 200 || len(body) < 100 {
				t.Fatalf("resource %s: status=%d bytes=%d", path, r.StatusCode, len(body))
			}
			if path == "/" {
				for _, marker := range []string{`rel="icon" type="image/svg+xml" href="/assets/hufu-mark.svg"`, "view-overview", "view-devices", "view-providers", "view-audit", "view-settings", `type="module"`, `type="password"`, "spkiFingerprint", "adminSpkiFingerprint", "copyAdminSpki", "sessionList", "kekSource"} {
					if !strings.Contains(string(body), marker) {
						t.Errorf("missing %s", marker)
					}
				}
			}
		})
	}
}

// fixtureHandler is an explicitly opt-in, in-memory C9 test double, never production code.
// It returns only safe projections and never echoes write bodies or supplied credentials.
func fixtureHandler() http.Handler {
	var lock sync.Mutex
	var kill, configured bool
	var events int
	var lastEventID string
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		panic(err)
	}
	csrf := hex.EncodeToString(random)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			http.FileServer(http.FS(Assets)).ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		if path == "auth/csrf" {
			http.SetCookie(w, &http.Cookie{Name: "__Host-hufu_admin_csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode})
			w.WriteHeader(204)
			return
		}
		if r.Method != "GET" {
			c, err := r.Cookie("__Host-hufu_admin_csrf")
			if err != nil || c.Value != csrf || r.Header.Get("X-CSRF-Token") != csrf {
				http.Error(w, "verification required", 403)
				return
			}
		}
		now := time.Now()
		lock.Lock()
		defer lock.Unlock()
		if path == "events" {
			events++
			lastEventID = r.Header.Get("Last-Event-ID")
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "retry: 1000\nid: event-%d\nevent: audit\ndata: {\"id\":\"event-%d\",\"time\":%q,\"kind\":\"离线契约验证\",\"outcome\":\"ALLOW\"}\n\n", events, events, now.UTC().Format(time.RFC3339))
			return // deliberate disconnect verifies native reconnect and Last-Event-ID
		}
		w.Header().Set("Content-Type", "application/json")
		var value any
		switch {
		case path == "session":
			value = map[string]any{"username": "console-test", "expiresAt": now.Add(time.Hour)}
		case path == "overview":
			value = map[string]any{"gateway": map[string]any{"status": "online", "tunnel_address": "gateway.example.test:443", "admin_origin": "https://127.0.0.1:8443", "spki_fingerprint": "sha256:" + strings.Repeat("a", 64), "admin_spki_fingerprint": "sha256:" + strings.Repeat("b", 64)}, "metrics": map[string]int{"active_devices": 3, "pending_requests": 1, "active_credentials": 2, "today_allow": 128, "today_deny": 7}}
		case path == "devices":
			value = map[string]any{"devices": []any{map[string]any{"id": "device-1", "hostname": "离线验证工作站", "os": "Windows", "arch": "amd64", "fingerprint": "sha256:public-device-fingerprint", "status": "active", "last_seen_at": now.Unix(), "ip": "192.0.2.10"}}, "pending_bind_requests": []any{map[string]any{"id": "bind-1", "hostname": "待审批测试设备", "os": "Linux", "arch": "arm64", "fingerprint": "sha256:public-bind-fingerprint", "source_ip": "192.0.2.11", "expires_at": now.Add(5 * time.Minute).Unix()}}}
		case path == "providers" && r.Method == "GET":
			value = map[string]any{"providers": []any{map[string]any{"id": "provider-1", "name": "离线 GitHub App", "kind": "githubapp", "base_url": "https://github.example.test", "status": "active", "enabled": true, "credential_configured": configured, "expires_at": now.Add(time.Hour).Unix()}}}
		case path == "policies" && r.Method == "GET":
			value = map[string]any{"policies": []any{map[string]any{"id": "policy-1", "device_id": "device-1", "provider_id": "provider-1", "resource_pattern": "team/project", "actions": []string{"git:pull"}, "route_mode": "short_token", "max_ttl_sec": 900, "enabled": true}}}
		case path == "audit":
			value = map[string]any{"events": []any{map[string]any{"id": "audit-1", "time": now, "kind": "git:pull", "outcome": "ALLOW", "device_id": "device-1", "provider_id": "provider-1", "resource": "team/project"}, map[string]any{"id": "audit-2", "time": now.Add(-time.Minute), "kind": "git:push", "outcome": "DENY", "reason": "NO_MATCHING_POLICY"}}}
		case path == "settings":
			value = map[string]any{"version": "v0.1 · 离线契约验证", "license": "测试夹具，许可信息待运行时提供", "passkey": map[string]any{"enabled": false, "reason": "该能力尚未启用"}, "security": map[string]any{"totp_enabled": true, "kek_source": "test fixture (只读)"}}
		case path == "kill-switch" && r.Method == "GET":
			value = map[string]bool{"enabled": kill}
		case path == "kill-switch" && r.Method == "PUT":
			var body struct {
				Enabled bool `json:"enabled"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				w.WriteHeader(400)
				return
			}
			kill = body.Enabled
			w.WriteHeader(204)
			return
		case path == "credentials" || strings.HasSuffix(path, "/retry-revoke") || strings.HasSuffix(path, "/pause") || strings.HasSuffix(path, "/resume"):
			w.WriteHeader(501)
			return
		case path == "auth/passkey/begin":
			w.WriteHeader(501)
			return
		case path == "test-state":
			value = map[string]any{"events": events, "last_event_id": lastEventID, "configured": configured}
		case strings.HasPrefix(path, "providers") && r.Method != "GET":
			configured = true
			w.WriteHeader(204)
			return
		case r.Method != "GET":
			w.WriteHeader(204)
			return
		default:
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(value)
	})
}

func TestFixtureHTTPSWriteOnlyAndSSEResume(t *testing.T) {
	s := httptest.NewTLSServer(fixtureHandler())
	defer s.Close()
	client := s.Client()
	r, err := client.Get(s.URL + "/api/v1/auth/csrf")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 204 || len(r.Cookies()) != 1 {
		t.Fatal("CSRF bootstrap contract")
	}
	cookie := r.Cookies()[0]
	if !cookie.Secure || cookie.Path != "/" || cookie.Name != "__Host-hufu_admin_csrf" {
		t.Fatal("unsafe CSRF cookie attributes")
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]string{"credential": hex.EncodeToString(secret)})
	request, _ := http.NewRequest("PUT", s.URL+"/api/v1/providers/provider-1/credentials", strings.NewReader(string(payload)))
	request.AddCookie(cookie)
	request.Header.Set("X-CSRF-Token", cookie.Value)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal("write rejected")
	}
	r, err = client.Get(s.URL + "/api/v1/providers")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, prohibited := range []string{hex.EncodeToString(secret), `"credential":`, `"token":`, `"pat":`, `"private_key":`, `"password":`} {
		if strings.Contains(string(body), prohibited) {
			t.Fatal("response contains sensitive value or key")
		}
	}
	request, _ = http.NewRequest("GET", s.URL+"/api/v1/events", nil)
	request.Header.Set("Last-Event-ID", "event-before-reconnect")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	r, err = client.Get(s.URL + "/api/v1/test-state")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var state struct {
		LastEventID string `json:"last_event_id"`
	}
	if json.NewDecoder(r.Body).Decode(&state) != nil || state.LastEventID != "event-before-reconnect" {
		t.Fatal("SSE resume header missing")
	}
}

func TestConsolePreviewServer(t *testing.T) {
	if os.Getenv("HUFU_WEB_PREVIEW") != "1" {
		t.Skip("opt-in local fixture server")
	}
	handler := fixtureHandler()
	s := httptest.NewServer(handler)
	defer s.Close()
	tls := httptest.NewTLSServer(handler)
	defer tls.Close()
	t.Logf("HUFU_WEB_PREVIEW_URL=%s", s.URL)
	t.Logf("HUFU_WEB_PREVIEW_TLS_URL=%s", tls.URL)
	<-time.After(time.Hour)
}
