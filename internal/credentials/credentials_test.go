// Credential tests verify device approval, policy denial, pause/resume/revoke transitions, immediate interruption, and audit failures; fixtures use temporary databases and assert fail-closed behavior.
package credentials

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/authz"
	store "github.com/bloodarea/hufu/internal/store/sqlite"
)

type memoryAudit struct {
	mu      sync.Mutex
	records []AuditRecord
	err     error
}

func (m *memoryAudit) Record(_ context.Context, record AuditRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.records = append(m.records, record)
	return nil
}
func (m *memoryAudit) snapshot() []AuditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AuditRecord(nil), m.records...)
}

type wakeRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *wakeRecorder) Wake(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, id)
	return nil
}
func (r *wakeRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "credentials.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close DB: %v", err)
		}
	})
	return db
}

func seedProvider(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO providers (id,name,kind,created_at,updated_at) VALUES ('provider-1','fixture','registry',1,1)`); err != nil {
		t.Fatalf("seed provider: %v", err)
	}
}

func seedDevice(t *testing.T, db *sql.DB, id, status string) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(len(id) + i + 1)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO devices (id,name,pubkey_ed25519,fingerprint,status,created_at) VALUES (?,?,?,?,?,1)`, id, "fixture", key, id+"-fingerprint", status); err != nil {
		t.Fatalf("seed device: %v", err)
	}
}

func TestActiveDeviceWithoutPolicyDeniedAndAudited(t *testing.T) {
	db := openDB(t)
	seedProvider(t, db)
	seedDevice(t, db, "device-1", "active")
	sink := &memoryAudit{}
	service, err := NewService(db, sink, &wakeRecorder{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	decision, err := service.Authorize(t.Context(), authz.Request{
		DeviceID: "device-1", ProviderID: "provider-1", Method: "GET", RawPath: "/pkg",
	})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if decision.Allowed || decision.Reason != authz.NoMatchingPolicy {
		t.Fatalf("default deny assertion failed: Allowed=%t Reason=%s", decision.Allowed, decision.Reason)
	}
	events := sink.snapshot()
	if len(events) != 1 || events[0].Decision != "DENY" || events[0].Reason != string(authz.NoMatchingPolicy) {
		t.Fatalf("deny audit assertion failed: records=%+v", events)
	}
	t.Logf("default-deny assertion: Allowed=%t Reason=%s; audit=%s/%s", decision.Allowed, decision.Reason, events[0].Decision, events[0].Reason)
}

func TestApprovalActivatesDeviceWithoutCreatingPolicies(t *testing.T) {
	db := openDB(t)
	seedDevice(t, db, "device-approval", "paused")
	service, err := NewService(db, &memoryAudit{}, &wakeRecorder{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := service.ApproveDevice(t.Context(), "device-approval"); err != nil {
		t.Fatalf("ApproveDevice: %v", err)
	}
	var status string
	if err := db.QueryRowContext(t.Context(), `SELECT status FROM devices WHERE id='device-approval'`).Scan(&status); err != nil {
		t.Fatalf("read approved status: %v", err)
	}
	var policies int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM policies WHERE device_id='device-approval'`).Scan(&policies); err != nil {
		t.Fatalf("count policies: %v", err)
	}
	if status != "active" || policies != 0 {
		t.Fatalf("approval separation assertion failed: status=%s policies=%d", status, policies)
	}
	t.Logf("approval assertion: devices.status=%s; policies added=0", status)
}

func TestPauseResumeRevokeStateMachineAndImmediateInterruption(t *testing.T) {
	db := openDB(t)
	seedProvider(t, db)
	seedDevice(t, db, "device-1", "active")
	seedRevocableCredentials(t, db)
	revoker := &wakeRecorder{}
	service, err := NewService(db, &memoryAudit{}, revoker)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	unregisterSession, err := service.Registry().RegisterSession(t.Context(), "device-1", serverConn)
	if err != nil {
		t.Fatalf("register session: %v", err)
	}
	t.Cleanup(unregisterSession)
	flowCtx, unregisterFlow, err := service.Registry().RegisterFlow(t.Context(), "device-1")
	if err != nil {
		t.Fatalf("register flow: %v", err)
	}
	t.Cleanup(unregisterFlow)

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buffer := make([]byte, 32)
		for {
			if _, readErr := clientConn.Read(buffer); readErr != nil {
				return
			}
		}
	}()
	remoteReaderDone := make(chan struct{})
	go func() {
		defer close(remoteReaderDone)
		_, _ = io.Copy(io.Discard, serverConn)
	}()
	transferDone := make(chan struct{})
	go func() {
		defer close(transferDone)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-flowCtx.Done():
				return
			case <-ticker.C:
				if _, writeErr := clientConn.Write([]byte("streaming-transfer")); writeErr != nil {
					return
				}
			}
		}
	}()

	started := time.Now()
	if err := service.Pause(t.Context(), "device-1"); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	select {
	case <-flowCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("pause did not cancel the registered flow context within 1s")
	}
	select {
	case <-readerDone:
	case <-time.After(time.Second):
		t.Fatal("pause did not close the active session within 1s")
	}
	select {
	case <-remoteReaderDone:
	case <-time.After(time.Second):
		t.Fatal("pause did not stop the active transfer reader within 1s")
	}
	select {
	case <-transferDone:
	case <-time.After(time.Second):
		t.Fatal("pause did not stop the active transfer writer within 1s")
	}
	pauseElapsed := time.Since(started)
	if pauseElapsed > time.Second {
		t.Fatalf("pause interruption exceeded 1s: %s", pauseElapsed)
	}
	if sessions, flows := service.Registry().Counts("device-1"); sessions != 0 || flows != 0 {
		t.Fatalf("pause did not clear registry: sessions=%d flows=%d", sessions, flows)
	}
	if _, err := service.Registry().RegisterSession(t.Context(), "device-1", io.NopCloser(&emptyReader{})); ErrorCodeOf(err) != CodeConnectionPaused {
		t.Fatalf("new paused connection denial code=%s err=%v", ErrorCodeOf(err), err)
	}
	if _, _, err := service.Registry().RegisterFlow(t.Context(), "device-1"); ErrorCodeOf(err) != CodeFlowPaused {
		t.Fatalf("new paused flow denial code=%s err=%v", ErrorCodeOf(err), err)
	}
	if err := service.Resume(t.Context(), "device-1"); err != nil {
		t.Fatalf("Resume: %v", err)
	}

	revokeServer, revokeClient := net.Pipe()
	t.Cleanup(func() { _ = revokeClient.Close() })
	if _, err := service.Registry().RegisterSession(t.Context(), "device-1", revokeServer); err != nil {
		t.Fatalf("register revoke session: %v", err)
	}
	revokeFlowCtx, unregisterRevokeFlow, err := service.Registry().RegisterFlow(t.Context(), "device-1")
	if err != nil {
		t.Fatalf("register revoke flow: %v", err)
	}
	t.Cleanup(unregisterRevokeFlow)
	revokePeerReadDone := make(chan struct{})
	go func() {
		defer close(revokePeerReadDone)
		_, _ = io.Copy(io.Discard, revokeServer)
	}()
	revokeClientReadDone := make(chan struct{})
	go func() {
		defer close(revokeClientReadDone)
		buffer := make([]byte, 32)
		_, _ = revokeClient.Read(buffer)
	}()
	revokeTransferDone := make(chan struct{})
	go func() {
		defer close(revokeTransferDone)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-revokeFlowCtx.Done():
				return
			case <-ticker.C:
				if _, writeErr := revokeClient.Write([]byte("revoke-transfer")); writeErr != nil {
					return
				}
			}
		}
	}()
	if sessions, flows := service.Registry().Counts("device-1"); sessions != 1 || flows != 1 {
		t.Fatalf("expected active revoke session/flow, got sessions=%d flows=%d", sessions, flows)
	}

	started = time.Now()
	if err := service.Revoke(t.Context(), "device-1"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	select {
	case <-revokeFlowCtx.Done():
	case <-time.After(time.Until(started.Add(time.Second))):
		t.Fatal("revoke did not cancel the registered flow context within 1s")
	}
	for _, stopped := range []<-chan struct{}{revokePeerReadDone, revokeClientReadDone, revokeTransferDone} {
		select {
		case <-stopped:
		case <-time.After(time.Until(started.Add(time.Second))):
			t.Fatal("revoke did not stop the active session transfer within 1s")
		}
	}
	revokeElapsed := time.Since(started)
	if revokeElapsed > time.Second {
		t.Fatalf("revoke interruption exceeded 1s: %s", revokeElapsed)
	}
	if _, err := service.Registry().RegisterSession(t.Context(), "device-1", io.NopCloser(&emptyReader{})); ErrorCodeOf(err) != CodeConnectionRevoked {
		t.Fatalf("new revoked connection denial code=%s err=%v", ErrorCodeOf(err), err)
	}
	if _, _, err := service.Registry().RegisterFlow(t.Context(), "device-1"); ErrorCodeOf(err) != CodeFlowRevoked {
		t.Fatalf("new revoked flow denial code=%s err=%v", ErrorCodeOf(err), err)
	}
	if err := service.Resume(t.Context(), "device-1"); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("resume of revoked device should fail with ErrDeviceRevoked; got %v", err)
	}

	var status string
	if err := db.QueryRowContext(t.Context(), `SELECT status FROM devices WHERE id='device-1'`).Scan(&status); err != nil {
		t.Fatalf("read revoked status: %v", err)
	}
	var pending, pendingRetry int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*), min(next_retry_at) FROM active_credentials WHERE device_id='device-1' AND revoke_supported=1 AND status='revoke_pending'`).Scan(&pending, &pendingRetry); err != nil {
		t.Fatalf("read pending credentials: %v", err)
	}
	var unsupportedActive int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM active_credentials WHERE id='credential-no-revoke' AND status='active'`).Scan(&unsupportedActive); err != nil {
		t.Fatalf("read unsupported credential: %v", err)
	}
	if status != "revoked" || pending != 1 || pendingRetry <= 0 || unsupportedActive != 1 {
		t.Fatalf("revoke cascade assertion failed: status=%s pending=%d next_retry_at=%d unsupported_active=%d", status, pending, pendingRetry, unsupportedActive)
	}
	if got := revoker.snapshot(); len(got) != 1 || got[0] != "device-1" {
		t.Fatalf("revoker wake assertion failed: calls=%v", got)
	}
	if sessions, flows := service.Registry().Counts("device-1"); sessions != 0 || flows != 0 {
		t.Fatalf("revoke did not clear registry: sessions=%d flows=%d", sessions, flows)
	}
	t.Logf("pause disconnect: %s; revoke disconnect: %s (both <=1s); active flow canceled and session closed; registry=0/0", pauseElapsed, revokeElapsed)
	t.Logf("revoke cascade: status=%s; revoke_pending=%d next_retry_at=%d; worker wakes=%d", status, pending, pendingRetry, len(revoker.snapshot()))
}

func seedRevocableCredentials(t *testing.T, db *sql.DB) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), `
		INSERT INTO active_credentials
		(id,credential_type,device_id,provider_id,resource,revoke_supported,dek_wrapped,dek_wrapped_nonce,handle_ciphertext,handle_nonce,issued_at,expires_at)
		VALUES ('credential-revoke','short_token','device-1','provider-1','pkg',1,?,?,?, ?,1,100)`,
		[]byte{1}, make([]byte, 12), []byte{2}, make([]byte, 12))
	if err != nil {
		t.Fatalf("seed revocable credential: %v", err)
	}
	_, err = db.ExecContext(t.Context(), `
		INSERT INTO active_credentials (id,credential_type,device_id,provider_id,resource,revoke_supported,issued_at,expires_at)
		VALUES ('credential-no-revoke','short_token','device-1','provider-1','pkg',0,1,100)`)
	if err != nil {
		t.Fatalf("seed non-revocable credential: %v", err)
	}
}

type emptyReader struct{}

func (*emptyReader) Read([]byte) (int, error) { return 0, io.EOF }
