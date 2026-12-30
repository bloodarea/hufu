// This file verifies runtime kill-switch wiring, audit rollback, Admin access and worker isolation.
package runtime

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/authz"
)

type failingKillSwitchAuditSink struct{}

func (failingKillSwitchAuditSink) Insert(context.Context, *sql.Tx, audit.Event) (audit.Event, error) {
	return audit.Event{}, errors.New("synthetic audit failure")
}

type tickingBackgroundWorker struct{ ticks atomic.Int64 }

func (w *tickingBackgroundWorker) Run(ctx context.Context) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			w.ticks.Add(1)
		}
	}
}

type runtimeAdminClient struct {
	handler http.Handler
	origin  string
	session *http.Cookie
	csrf    *http.Cookie
}

func newRuntimeAdminClient(t *testing.T, r *Runtime) runtimeAdminClient {
	t.Helper()
	const origin = "https://admin.test"
	handler, err := r.adminHandler(origin)
	if err != nil {
		t.Fatal(err)
	}
	session, csrf, err := admin.IssueSession(t.Context(), r.adminSessions, "test-admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key := admin.SessionKey(sha256.Sum256([]byte(session.Value)))
	if err := r.adminSessions.MarkPasswordVerified(t.Context(), key, time.Now()); err != nil {
		t.Fatal(err)
	}
	return runtimeAdminClient{handler: handler, origin: origin, session: session, csrf: csrf}
}

func (c runtimeAdminClient) request(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, c.origin+path, strings.NewReader(body))
	req.AddCookie(c.session)
	req.AddCookie(c.csrf)
	if method == http.MethodPut {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", c.origin)
		req.Header.Set(admin.CSRFHeader, c.csrf.Value)
	}
	response := httptest.NewRecorder()
	c.handler.ServeHTTP(response, req)
	return response
}

func TestKillSwitchAuditsCancelsFlowsAndLeavesAdminWorkerAvailable(t *testing.T) {
	worker := &tickingBackgroundWorker{}
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	cfg.CredentialWorker = worker
	service, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := service.Start(ctx); err != nil {
		_ = service.Shutdown(context.Background())
		t.Fatal(err)
	}
	defer func() { _ = service.Shutdown(context.Background()) }()

	if _, err := service.db.ExecContext(t.Context(), `INSERT INTO devices(id,name,pubkey_ed25519,fingerprint,status,created_at) VALUES('device-ks','test device',?,'fingerprint-ks','active',?)`, make([]byte, 32), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.ExecContext(t.Context(), `INSERT INTO providers(id,name,kind,status,created_at,updated_at) VALUES('provider-ks','test provider','registry','active',?,?)`, time.Now().Unix(), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.ExecContext(t.Context(), `INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,enabled,created_at,updated_at) VALUES('policy-ks','device-ks','provider-ks','@scope/pkg','["npm:install"]','proxy',3600,1,?,?)`, time.Now().Unix(), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	request := authz.Request{DeviceID: "device-ks", ProviderID: "provider-ks", Method: "GET", RawPath: "/@scope/pkg"}
	before, err := service.Authorize(t.Context(), request)
	if err != nil || before.Reason != authz.Allow {
		t.Fatalf("authorization before kill switch: decision=%+v err=%v", before, err)
	}
	flowCtx, unregister, err := service.RegisterManagedFlow(t.Context(), "device-ks")
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	client := newRuntimeAdminClient(t, service)
	workerStartedBy := time.Now().Add(time.Second)
	for worker.ticks.Load() == 0 && time.Now().Before(workerStartedBy) {
		time.Sleep(time.Millisecond)
	}
	if worker.ticks.Load() == 0 {
		t.Fatal("injected active_credentials reconciliation worker did not start")
	}

	started := time.Now()
	response := client.request(http.MethodPut, "/api/v1/kill-switch", `{"enabled":true}`)
	if response.Code != http.StatusNoContent {
		t.Fatalf("step-up kill-switch PUT status=%d body=%q", response.Code, response.Body.String())
	}
	select {
	case <-flowCtx.Done():
		elapsed := time.Since(started)
		t.Logf("managed flow interrupted after %s (limit <1s)", elapsed)
		if elapsed >= time.Second {
			t.Fatalf("managed flow interruption exceeded 1s: %s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("managed flow was not interrupted within 1s")
	}
	decision, err := service.Authorize(t.Context(), request)
	if err != nil || decision.Allowed || decision.Reason != authz.GlobalKillSwitch {
		t.Fatalf("authz decision after kill switch: decision=%+v err=%v", decision, err)
	}
	var value string
	if err := service.db.QueryRowContext(t.Context(), `SELECT value FROM meta_config WHERE key='global_kill_switch'`).Scan(&value); err != nil || value != "1" {
		t.Fatalf("authoritative key=%q err=%v", value, err)
	}
	var legacyCount int
	if err := service.db.QueryRowContext(t.Context(), `SELECT count(*) FROM meta_config WHERE key='kill_switch'`).Scan(&legacyCount); err != nil || legacyCount != 0 {
		t.Fatalf("unexpected legacy kill-switch key count=%d err=%v", legacyCount, err)
	}
	if got := client.request(http.MethodGet, "/api/v1/kill-switch", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"enabled":true`) {
		t.Fatalf("Admin kill-switch read while enabled: status=%d body=%q", got.Code, got.Body.String())
	}
	if got := client.request(http.MethodGet, "/api/v1/devices", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "device-ks") {
		t.Fatalf("Admin devices read while enabled: status=%d body=%q", got.Code, got.Body.String())
	}
	if got := client.request(http.MethodGet, "/api/v1/audit", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "kill_switch_changed") {
		t.Fatalf("Admin audit read while enabled: status=%d body=%q", got.Code, got.Body.String())
	}
	workerTicksBefore := worker.ticks.Load()
	deadline := time.Now().Add(time.Second)
	for worker.ticks.Load() <= workerTicksBefore && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if worker.ticks.Load() <= workerTicksBefore {
		t.Fatal("active_credentials worker tick stopped during kill switch")
	}

	response = client.request(http.MethodPut, "/api/v1/kill-switch", `{"enabled":false}`)
	if response.Code != http.StatusNoContent {
		t.Fatalf("step-up kill-switch restore status=%d body=%q", response.Code, response.Body.String())
	}
	decision, err = service.Authorize(t.Context(), request)
	if err != nil || !decision.Allowed || decision.Reason != authz.Allow {
		t.Fatalf("authorization after restore: decision=%+v err=%v", decision, err)
	}
	if enabled, err := service.KillSwitchEnabled(t.Context()); err != nil || enabled {
		t.Fatalf("kill switch not restored: enabled=%t err=%v", enabled, err)
	}
}

func TestKillSwitchAuditFailureRollsBackHighRiskWrite(t *testing.T) {
	service, err := OpenControlPlane(context.Background(), runtimeTestConfig(t, &testIdentityStore{}))
	if err != nil {
		t.Fatal(err)
	}
	defer service.Shutdown(context.Background())
	service.writer = audit.NewWriter(failingKillSwitchAuditSink{}, service.bus)
	client := newRuntimeAdminClient(t, service)
	response := client.request(http.MethodPut, "/api/v1/kill-switch", `{"enabled":true}`)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure status=%d body=%q", response.Code, response.Body.String())
	}
	var count int
	if err := service.db.QueryRowContext(t.Context(), `SELECT count(*) FROM meta_config WHERE key='global_kill_switch'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("audit failure modified global_kill_switch: row count=%d", count)
	}
	t.Log("audit sink failure returned 503; global_kill_switch remains absent after transaction rollback")
}
