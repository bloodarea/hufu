// HTTP integration tests exercise the real frozen Safety boundary, encrypted storage and audited rollback.
// All keys/proofs are generated offline; test credentials are random synthetic bytes and never logged.
package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
)

type adminWireWorker struct {
	wakes atomic.Int32
	fail  bool
}

func (w *adminWireWorker) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
func (w *adminWireWorker) Wake(context.Context, string) error {
	w.wakes.Add(1)
	if w.fail {
		return errors.New("synthetic worker failure")
	}
	return nil
}

type adminWireClient struct {
	r         *Runtime
	h         http.Handler
	sid, csrf *http.Cookie
}

func newAdminWireClient(t *testing.T) *adminWireClient {
	t.Helper()
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	cfg.CredentialWorker = &adminWireWorker{}
	r, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	r.adminGate.Lock()
	r.adminAccepting = true
	r.adminGate.Unlock()
	r.adminURL = "https://admin.test"
	r.tunnelAddr = "127.0.0.1:443"
	h, err := r.adminHandler(r.adminURL)
	if err != nil {
		t.Fatal(err)
	}
	sid, csrf, err := admin.IssueSession(t.Context(), r.adminSessions, "test-admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &adminWireClient{r, h, sid, csrf}
}
func (c *adminWireClient) step(t *testing.T, enabled bool) {
	t.Helper()
	at := time.Time{}
	if enabled {
		at = time.Now()
	}
	if err := c.r.adminSessions.MarkPasswordVerified(t.Context(), admin.SessionKey(sha256.Sum256([]byte(c.sid.Value))), at); err != nil {
		t.Fatal(err)
	}
}
func (c *adminWireClient) request(method, path, body string, authenticated, csrf bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, c.r.adminURL+path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	if authenticated {
		req.AddCookie(c.sid)
	}
	if csrf {
		req.AddCookie(c.csrf)
		req.Header.Set("Origin", c.r.adminURL)
		req.Header.Set(admin.CSRFHeader, c.csrf.Value)
	}
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	c.h.ServeHTTP(response, req)
	return response
}
func (c *adminWireClient) call(t *testing.T, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	got := c.request(method, path, body, true, true)
	if got.Code != want {
		t.Fatalf("%s %s status=%d want=%d fixed_error=%s", method, path, got.Code, want, got.Body.String())
	}
	t.Logf("HTTP %s %s -> %d", method, path, got.Code)
	return got
}
func wireJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
func wireID(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var v struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(response.Body.Bytes(), &v) != nil || v.ID == "" {
		t.Fatal("missing id response")
	}
	return v.ID
}
func wireSyntheticCredential(t *testing.T) string {
	t.Helper()
	v := make([]byte, 32)
	if _, err := rand.Read(v); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(v)
}
func (c *adminWireClient) provider(t *testing.T, name string) (string, string) {
	t.Helper()
	value := wireSyntheticCredential(t)
	response := c.call(t, "POST", "/api/v1/providers", wireJSON(t, map[string]any{"name": name, "kind": "npm", "base_url": "https://registry.example.test/", "credential": value}), 201)
	return wireID(t, response), value
}
func (c *adminWireClient) device(t *testing.T, id string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := identity.SPKIFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.r.db.Exec(`INSERT INTO devices(id,name,hostname,os,arch,pubkey_ed25519,fingerprint,status,created_at) VALUES(?,?,?,'windows','amd64',?,?,'active',?)`, id, id, id, pub, fp, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
}
func (c *adminWireClient) pending(t *testing.T) (bind.Request, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := c.r.binding.IssueChallenge(t.Context(), "127.0.0.1", pub)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := identity.SPKIFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	pending, code, err := c.r.binding.BindRequest(t.Context(), "127.0.0.1", pub, bind.Payload{PubkeyEd25519: pub, Fingerprint: fp, Hostname: "pending-workstation", OS: "windows", Arch: "amd64", Challenge: challenge, Signature: ed25519.Sign(priv, challenge)})
	if err != nil {
		t.Fatal(err)
	}
	return pending, code
}
func (c *adminWireClient) credential(t *testing.T, id, device, provider string) {
	t.Helper()
	value := []byte(wireSyntheticCredential(t))
	defer clear(value)
	aad, err := secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(id), secret.PrincipalID(provider), "handle", 1)
	if err != nil {
		t.Fatal(err)
	}
	e, err := secret.Encrypt(t.Context(), c.r.keys, aad, value)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.r.db.Exec(`INSERT INTO active_credentials(id,credential_type,device_id,provider_id,resource,revoke_supported,dek_wrapped,dek_wrapped_nonce,handle_ciphertext,handle_nonce,issued_at,expires_at) VALUES(?,'short_token',?,?,'owner/repo',1,?,?,?,?,?,?)`, id, device, provider, e.WrappedDEK, e.WrappedDEKNonce, e.Ciphertext, e.Nonce, time.Now().Unix(), time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
}
func wirePolicy(t *testing.T, device, provider string) string {
	return wireJSON(t, map[string]any{"device_id": device, "provider_id": provider, "resource_pattern": "@scope/pkg", "actions": []string{"npm:install"}, "route_mode": "proxy", "max_ttl_sec": 900, "enabled": true})
}

func TestAdminWireEveryBusinessRouteHTTP(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	pending, code := c.pending(t)
	c.call(t, "GET", "/api/v1/devices", "", 200)
	approved := c.call(t, "POST", "/api/v1/devices/"+pending.ID+"/approve", wireJSON(t, map[string]string{"code": code}), 200)
	device := wireID(t, approved)
	var policies int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM policies`).Scan(&policies); err != nil || policies != 0 {
		t.Fatal("approval created implicit policies")
	}
	t.Log("approval activated device; policies added = 0")
	c.call(t, "POST", "/api/v1/devices/"+pending.ID+"/approve", wireJSON(t, map[string]string{"code": code}), 409)
	provider, _ := c.provider(t, "route-provider")
	replacement := wireSyntheticCredential(t)
	c.call(t, "PUT", "/api/v1/providers/"+provider+"/credentials", wireJSON(t, map[string]string{"credential": replacement}), 204)
	c.call(t, "POST", "/api/v1/providers/"+provider+"/rotate", "{}", 204)
	policy := wireID(t, c.call(t, "POST", "/api/v1/policies", wirePolicy(t, device, provider), 201))
	c.call(t, "PUT", "/api/v1/policies/"+policy, wirePolicy(t, device, provider), 204)
	read, err := c.r.Authorize(t.Context(), authz.Request{DeviceID: device, ProviderID: provider, Method: "GET", RawPath: "/@scope/pkg"})
	if err != nil || !read.Allowed {
		t.Fatal("explicit read policy did not authorize read")
	}
	write, err := c.r.Authorize(t.Context(), authz.Request{DeviceID: device, ProviderID: provider, Method: "PUT", RawPath: "/@scope/pkg"})
	if err != nil || write.Allowed {
		t.Fatal("read grant implicitly authorized write")
	}
	t.Log("npm:install alone permits GET and denies PUT")
	statusPath := "/api/v1/providers/" + provider + "/status"
	c.call(t, "PATCH", statusPath, `{}`, 400)
	c.call(t, "PATCH", statusPath, `{"enabled":false}`, 204)
	c.call(t, "PATCH", statusPath, `{"enabled":false}`, 204)
	paused, err := c.r.Authorize(t.Context(), authz.Request{DeviceID: device, ProviderID: provider, Method: "GET", RawPath: "/@scope/pkg"})
	if err != nil || paused.Allowed {
		t.Fatal("paused provider allowed new access")
	}
	c.call(t, "PATCH", statusPath, `{"enabled":true}`, 204)
	resumed, err := c.r.Authorize(t.Context(), authz.Request{DeviceID: device, ProviderID: provider, Method: "GET", RawPath: "/@scope/pkg"})
	if err != nil || !resumed.Allowed {
		t.Fatal("resume did not restore existing read grant")
	}
	for _, action := range []string{"provider.paused", "provider.resumed"} {
		var count int
		if err := c.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE action=? AND resource=?`, action, provider).Scan(&count); err != nil || count != 1 {
			t.Fatalf("audit %s: count = %d, error = %v", action, count, err)
		}
	}
	c.call(t, "DELETE", "/api/v1/providers/"+provider, "{}", 409)
	for _, path := range []string{"overview", "devices", "providers", "policies", "credentials", "settings", "audit", "kill-switch"} {
		c.call(t, "GET", "/api/v1/"+path, "", 200)
	}
	c.call(t, "PUT", "/api/v1/settings/auth", "{}", 400)
	c.call(t, "POST", "/api/v1/devices/"+device+"/pause", "{}", 204)
	c.call(t, "POST", "/api/v1/devices/"+device+"/resume", "{}", 204)
	c.credential(t, "route-credential", device, provider)
	c.call(t, "POST", "/api/v1/credentials/route-credential/retry-revoke", "{}", 204)
	c.call(t, "POST", "/api/v1/devices/"+device+"/revoke", "{}", 204)
	c.call(t, "POST", "/api/v1/devices/"+device+"/resume", "{}", 409)
	c.call(t, "PUT", "/api/v1/kill-switch", `{"enabled":true}`, 204)
	c.call(t, "PUT", "/api/v1/kill-switch", `{"enabled":false}`, 204)
	c.call(t, "DELETE", "/api/v1/policies/"+policy, "{}", 204)
	unused, _ := c.provider(t, "unused-provider")
	c.call(t, "DELETE", "/api/v1/providers/"+unused, "{}", 204)
	// A deadline ends the real SSE stream after it has emitted its retry prelude.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest("GET", c.r.adminURL+"/api/v1/events", nil).WithContext(ctx)
	req.AddCookie(c.sid)
	response := httptest.NewRecorder()
	c.h.ServeHTTP(response, req)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "retry: 1000") {
		t.Fatal("SSE route not connected")
	}
	t.Log("HTTP GET /api/v1/events -> 200 text/event-stream")
}

func TestAdminWireAuthenticationCSRFFirstAndStepUpMatrix(t *testing.T) {
	c := newAdminWireClient(t)
	// Every real business route is behind the frozen middleware.
	for _, route := range admin.Routes() {
		if route.Permission == admin.Public || strings.Contains(route.Path, "/auth/") || route.Path == "/api/v1/session" {
			continue
		}
		path := strings.ReplaceAll(route.Path, "{id}", "missing")
		if got := c.request(route.Method, path, "{}", false, true); got.Code != 401 {
			t.Fatalf("unauthenticated %s -> %d", route.Key(), got.Code)
		}
		if route.Method != "GET" {
			if got := c.request(route.Method, path, "{}", true, false); got.Code != 403 {
				t.Fatalf("missing CSRF %s -> %d", route.Key(), got.Code)
			}
		}
		if route.Permission == admin.PasswordStepUp {
			if got := c.request(route.Method, path, "{}", true, true); got.Code != 403 {
				t.Fatalf("missing step-up %s -> %d", route.Key(), got.Code)
			}
			t.Logf("missing step-up: %s -> 403", route.Key())
		}
	}
	c.step(t, true)
	c.call(t, "POST", "/api/v1/settings/kek/rotate", "{}", http.StatusNotFound)
	c.step(t, false)
	pending, code := c.pending(t)
	device := wireID(t, c.call(t, "POST", "/api/v1/devices/"+pending.ID+"/approve", wireJSON(t, map[string]string{"code": code}), 200))
	c.call(t, "POST", "/api/v1/devices/"+device+"/pause", "{}", 204)
	c.call(t, "POST", "/api/v1/devices/"+device+"/resume", "{}", 204)
	c.call(t, "GET", "/api/v1/credentials", "", 200)
	t.Log("approve/pause/resume succeed without step-up; all mutations reject missing CSRF")
}

func TestAdminWireEncryptedProviderAndGETZeroPlaintext(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	c.device(t, "safe-device")
	id, first := c.provider(t, "safe-provider")
	second := wireSyntheticCredential(t)
	c.call(t, "PUT", "/api/v1/providers/"+id+"/credentials", wireJSON(t, map[string]string{"credential": second}), 204)
	var envelope secret.Envelope
	if err := c.r.db.QueryRow(`SELECT dek_wrapped,dek_wrapped_nonce,secrets_ciphertext,secrets_nonce,kek_version,crypto_version FROM providers WHERE id=?`, id).Scan(&envelope.WrappedDEK, &envelope.WrappedDEKNonce, &envelope.Ciphertext, &envelope.Nonce, &envelope.KEKVersion, &envelope.CryptoVersion); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(envelope.Ciphertext, []byte(second)) || len(envelope.Nonce) != 12 || len(envelope.WrappedDEKNonce) != 12 || bytes.Equal(envelope.Nonce, envelope.WrappedDEKNonce) {
		t.Fatal("invalid per-row encryption")
	}
	aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", 1)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := secret.Decrypt(t.Context(), c.r.keys, aad, envelope)
	if err != nil || string(plaintext) != second {
		t.Fatal("encrypted replacement cannot be decrypted with bound AAD")
	}
	clear(plaintext)
	// Even malicious legacy opaque configuration and upstream error text are never projected.
	_, err = c.r.db.Exec(`UPDATE providers SET config_json=? WHERE id=?`, wireJSON(t, map[string]string{"token": first, "secret": second, "private_key": first, "authorization": second}), id)
	if err != nil {
		t.Fatal(err)
	}
	c.credential(t, "safe-ledger", "safe-device", id)
	_, err = c.r.db.Exec(`UPDATE active_credentials SET last_error=? WHERE id='safe-ledger'`, first)
	if err != nil {
		t.Fatal(err)
	}
	pending, code := c.pending(t)
	for _, path := range []string{"overview", "devices", "providers", "policies", "credentials", "settings", "audit", "kill-switch", "session"} {
		response := c.call(t, "GET", "/api/v1/"+path, "", 200)
		assertWireNoSecrets(t, response.Body.Bytes(), []string{first, second, code})
	}
	// json:"-" fields remain masked even if future code mistakenly fills the DTO.
	view := adminProviderView{ProviderView: admin.ProviderView{ID: "safe", Token: first, Secret: second, PAT: first, PrivateKey: second, Authorization: first}}
	assertWireNoSecrets(t, []byte(wireJSON(t, view)), []string{first, second})
	response := c.call(t, "GET", "/api/v1/devices", "", 200)
	var devices struct {
		Devices []adminDeviceView      `json:"devices"`
		Pending []adminPendingBindView `json:"pending_bind_requests"`
	}
	if json.Unmarshal(response.Body.Bytes(), &devices) != nil || len(devices.Pending) != 1 || devices.Pending[0].ID != pending.ID {
		t.Fatal("required pending_bind_requests queue missing")
	}
	t.Log("GET safe projections: no credential keys, plaintext, encrypted envelopes, short codes, or upstream errors; pending_bind_requests present")
}
func assertWireNoSecrets(t *testing.T, raw []byte, values []string) {
	t.Helper()
	for _, value := range values {
		if value != "" && bytes.Contains(raw, []byte(value)) {
			t.Fatal("GET serialization leaked synthetic confidential value")
		}
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		t.Fatal("invalid JSON projection")
	}
	forbidden := map[string]bool{"token": true, "access_token": true, "refresh_token": true, "secret": true, "pat": true, "private_key": true, "authorization": true, "password": true, "password_hash": true, "credential": true, "secrets_ciphertext": true, "secrets_nonce": true, "dek_wrapped": true, "dek_wrapped_nonce": true, "handle_ciphertext": true, "handle_nonce": true, "code_hash": true, "code": true, "config_json": true, "last_error": true}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for key, child := range x {
				if forbidden[strings.ToLower(key)] {
					t.Fatalf("forbidden GET key %s", key)
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(value)
}

func TestAdminWireApprovalConcurrentReplayAndExpiry(t *testing.T) {
	c := newAdminWireClient(t)
	pending, code := c.pending(t)
	body := wireJSON(t, map[string]string{"code": code})
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- c.request("POST", "/api/v1/devices/"+pending.ID+"/approve", body, true, true).Code
		}()
	}
	wg.Wait()
	close(statuses)
	successes, conflicts := 0, 0
	for status := range statuses {
		if status == 200 {
			successes++
		}
		if status == 409 {
			conflicts++
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent approval successes=%d conflicts=%d", successes, conflicts)
	}
	var devices, policies, approved int
	if err := c.r.db.QueryRow(`SELECT (SELECT count(*) FROM devices),(SELECT count(*) FROM policies),(SELECT count(*) FROM device_bind_requests WHERE status='approved')`).Scan(&devices, &policies, &approved); err != nil || devices != 1 || policies != 0 || approved != 1 {
		t.Fatal("approval atomicity or explicit policy boundary violated")
	}
	expired, expiredCode := c.pending(t)
	if _, err := c.r.db.Exec(`UPDATE device_bind_requests SET created_at=?,expires_at=? WHERE id=?`, time.Now().Add(-10*time.Minute).Unix(), time.Now().Add(-time.Minute).Unix(), expired.ID); err != nil {
		t.Fatal(err)
	}
	c.call(t, "POST", "/api/v1/devices/"+expired.ID+"/approve", wireJSON(t, map[string]string{"code": expiredCode}), 409)
	t.Log("same request/code concurrent approval: exactly one 200 and one 409; expired request 409; policies added = 0")
}

type wireFailAudit struct{ calls atomic.Int32 }

func (s *wireFailAudit) Insert(context.Context, *sql.Tx, audit.Event) (audit.Event, error) {
	s.calls.Add(1)
	return audit.Event{}, errors.New("synthetic sink failure")
}
func wireSnapshot(t *testing.T, r *Runtime) map[string][32]byte {
	t.Helper()
	result := map[string][32]byte{}
	for _, table := range []string{"providers", "devices", "policies", "device_bind_requests", "active_credentials", "meta_config", "audit_logs"} {
		rows, err := r.db.Query(`SELECT * FROM ` + table + ` ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		data := make([][]any, 0)
		for rows.Next() {
			values := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range values {
				ptrs[i] = &values[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			data = append(data, values)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		result[table] = sha256.Sum256(raw)
	}
	return result
}
func TestAdminWireEveryCriticalMutationAuditFailureRollsBack(t *testing.T) {
	for _, operation := range []string{"provider-create", "provider-replace", "provider-rotate", "provider-delete", "policy-create", "policy-update", "policy-delete", "approve", "pause", "resume", "revoke", "retry-revoke", "kill-switch", "auth-rotate"} {
		t.Run(operation, func(t *testing.T) {
			c := newAdminWireClient(t)
			c.step(t, true)
			c.device(t, "rollback-device")
			provider, _ := c.provider(t, "rollback-provider")
			pending, code := c.pending(t)
			c.credential(t, "rollback-credential", "rollback-device", provider)
			policy := wireID(t, c.call(t, "POST", "/api/v1/policies", wirePolicy(t, "rollback-device", provider), 201))
			unused, _ := c.provider(t, "rollback-unused")
			method, path, body := "POST", "", "{}"
			switch operation {
			case "provider-create":
				path = "/api/v1/providers"
				body = wireJSON(t, map[string]string{"name": "new-rollback", "kind": "genericgit", "base_url": "https://git.example.test/", "credential": wireSyntheticCredential(t)})
			case "provider-replace":
				method = "PUT"
				path = "/api/v1/providers/" + provider + "/credentials"
				body = wireJSON(t, map[string]string{"credential": wireSyntheticCredential(t)})
			case "provider-rotate":
				path = "/api/v1/providers/" + provider + "/rotate"
			case "auth-rotate":
				method = "PUT"
				path = "/api/v1/settings/auth"
				body = wireJSON(t, map[string]string{"password": "synthetic-rollback-password"})
				// The route needs a provisioned administrator to rotate; without one
				// the handler would fail before it ever reaches the audit sink.
				if _, err := c.r.ProvisionAdmin(t.Context(), "test-admin", []byte("synthetic-existing-password"), time.Now()); err != nil {
					t.Fatal(err)
				}
			case "provider-delete":
				method = "DELETE"
				path = "/api/v1/providers/" + unused
			case "policy-create":
				path = "/api/v1/policies"
				body = strings.Replace(wirePolicy(t, "rollback-device", provider), "@scope/pkg", "@scope/another", 1)
			case "policy-update":
				method = "PUT"
				path = "/api/v1/policies/" + policy
				body = strings.Replace(wirePolicy(t, "rollback-device", provider), "@scope/pkg", "@scope/another", 1)
			case "policy-delete":
				method = "DELETE"
				path = "/api/v1/policies/" + policy
			case "approve":
				path = "/api/v1/devices/" + pending.ID + "/approve"
				body = wireJSON(t, map[string]string{"code": code})
			case "pause", "resume", "revoke":
				path = "/api/v1/devices/rollback-device/" + operation
				if operation == "resume" {
					if _, err := c.r.db.Exec(`UPDATE devices SET status='paused' WHERE id='rollback-device'`); err != nil {
						t.Fatal(err)
					}
				}
			case "retry-revoke":
				path = "/api/v1/credentials/rollback-credential/retry-revoke"
			case "kill-switch":
				method = "PUT"
				path = "/api/v1/kill-switch"
				body = `{"enabled":true}`
			}
			before := wireSnapshot(t, c.r)
			sink := &wireFailAudit{}
			c.r.writer = audit.NewWriter(sink, c.r.bus)
			c.call(t, method, path, body, 503)
			if sink.calls.Load() != 1 {
				t.Fatal("request never reached injected audit sink; middleware must not mask rollback assertion")
			}
			after := wireSnapshot(t, c.r)
			for table, hash := range before {
				if after[table] != hash {
					t.Fatalf("audit failure changed %s", table)
				}
			}
			if c.r.cfg.CredentialWorker.(*adminWireWorker).wakes.Load() != 0 {
				t.Fatal("rollback incorrectly woke worker")
			}
			t.Log("failing audit sink invoked once; all seven business/audit tables unchanged; worker wakes = 0")
		})
	}
}

func TestAdminWireRejectAndRenameDevices(t *testing.T) {
	c := newAdminWireClient(t)
	rejected, code := c.pending(t)
	path := "/api/v1/devices/" + rejected.ID
	c.call(t, "POST", path+"/reject", "{}", 204)
	c.call(t, "POST", path+"/reject", "{}", 409)
	c.call(t, "POST", path+"/approve", wireJSON(t, map[string]string{"code": code}), 409)
	var status string
	if err := c.r.db.QueryRow(`SELECT status FROM device_bind_requests WHERE id=?`, rejected.ID).Scan(&status); err != nil || status != "rejected" {
		t.Fatalf("rejected status = %q, error = %v", status, err)
	}
	var count int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM devices`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rejection activated devices: count = %d, error = %v", count, err)
	}
	pending, code := c.pending(t)
	device := wireID(t, c.call(t, "POST", "/api/v1/devices/"+pending.ID+"/approve", wireJSON(t, map[string]string{"code": code}), 200))
	path = "/api/v1/devices/" + device
	c.call(t, "PATCH", path, `{"name":" "}`, 400)
	for range 2 {
		c.call(t, "PATCH", path, `{"name":" 办公电脑 "}`, 204)
	}
	var name, fingerprint string
	if err := c.r.db.QueryRow(`SELECT name,fingerprint,status FROM devices WHERE id=?`, device).Scan(&name, &fingerprint, &status); err != nil || name != "办公电脑" || fingerprint != pending.Fingerprint || status != "active" {
		t.Fatalf("rename state = %q, %q, %q, error = %v", name, fingerprint, status, err)
	}
	for _, action := range []string{"device.rename", "device.bind_reject"} {
		if err := c.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE action=?`, action).Scan(&count); err != nil || count != 1 {
			t.Fatalf("audit %s: count = %d, error = %v", action, count, err)
		}
	}
}
