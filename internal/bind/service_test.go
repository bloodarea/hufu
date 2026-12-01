// Device-flow tests verify expiry, wrong-code lockout, single-use consumption, HMAC-only persistence, method gates, and signed peer challenges; fixtures use temporary SQLite state and never real credentials.
package bind

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	store "github.com/bloodarea/hufu/internal/store/sqlite"
	"golang.org/x/crypto/hkdf"
)

type fixedKeys struct{ key []byte }

func (p fixedKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, errors.New("unexpected synthetic KEK version")
	}
	return bytes.Clone(p.key), nil
}

func openBindDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "bind.db"))
	if err != nil {
		t.Fatalf("open test DB: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test DB: %v", err)
		}
	})
	return db
}

func newTestService(t *testing.T, db *sql.DB, now func() time.Time) *Service {
	t.Helper()
	service, err := NewService(db, fixedKeys{key: bytes.Repeat([]byte{0x5a}, 32)}, 1, WithClock(now))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return service
}

type enrollment struct {
	service *Service
	pub     ed25519.PublicKey
	ip      string
	code    string
	request Request
}

func enroll(t *testing.T, service *Service, ip string) enrollment {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := identity.SPKIFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := service.IssueChallenge(t.Context(), ip, pub)
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	payload := Payload{
		PubkeyEd25519: bytes.Clone(pub), Fingerprint: fingerprint,
		Hostname: "fixture-host", OS: "test-os", Arch: "test-arch",
		Challenge: challenge, Signature: ed25519.Sign(private, challenge),
	}
	request, code, err := service.BindRequest(t.Context(), ip, pub, payload)
	if err != nil {
		t.Fatalf("BindRequest: %v", err)
	}
	return enrollment{service: service, pub: pub, ip: ip, code: code, request: request}
}

func scalar(t *testing.T, db *sql.DB, query string, args ...any) int64 {
	t.Helper()
	var value int64
	if err := db.QueryRowContext(t.Context(), query, args...).Scan(&value); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return value
}

func TestDeviceFlowExpiredCodeIsRejected(t *testing.T) {
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	db := openBindDB(t)
	service := newTestService(t, db, func() time.Time { return clock })
	item := enroll(t, service, "192.0.2.10")
	clock = clock.Add(DefaultRequestTTL + time.Second)
	_, err := service.ApproveCode(t.Context(), item.code, item.ip, item.request.Fingerprint)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("ApproveCode after expiry = %v, want ErrExpired", err)
	}
	if got := scalar(t, db, `SELECT count(*) FROM device_bind_requests WHERE id=? AND status='expired' AND consumed_at IS NOT NULL`, item.request.ID); got != 1 {
		t.Fatalf("expired request rows=%d, want 1", got)
	}
	t.Log("--- PASS: expired request beyond 300 seconds is rejected and invalidated")
}

func TestDeviceFlowWrongCodeLocksIPAndFingerprint(t *testing.T) {
	clock := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	db := openBindDB(t)
	service := newTestService(t, db, func() time.Time { return clock })
	item := enroll(t, service, "192.0.2.11")
	wrong := "00000000"
	if wrong == item.code {
		wrong = "00000001"
	}
	for attempt := 1; attempt <= 5; attempt++ {
		_, err := service.ApproveCode(t.Context(), wrong, item.ip, item.request.Fingerprint)
		if attempt < 5 && !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("attempt %d error=%v, want ErrInvalidCode", attempt, err)
		}
		if attempt == 5 && !errors.Is(err, ErrRateLimited) {
			t.Fatalf("attempt %d error=%v, want ErrRateLimited", attempt, err)
		}
	}
	if _, err := service.ApproveCode(t.Context(), item.code, item.ip, item.request.Fingerprint); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("correct code during lockout error=%v, want ErrRateLimited", err)
	}
	t.Log("--- PASS: repeated wrong codes lock the source IP and fingerprint")
}

func TestDeviceFlowConsumedCodeCannotBeReplayed(t *testing.T) {
	clock := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	db := openBindDB(t)
	service := newTestService(t, db, func() time.Time { return clock })
	item := enroll(t, service, "192.0.2.12")
	if _, err := service.ApproveCode(t.Context(), item.code, item.ip, item.request.Fingerprint); err != nil {
		t.Fatalf("first approval: %v", err)
	}
	if _, err := service.ApproveCode(t.Context(), item.code, item.ip, item.request.Fingerprint); !errors.Is(err, ErrConsumed) {
		t.Fatalf("replay error=%v, want ErrConsumed", err)
	}
	if got := scalar(t, db, `SELECT count(*) FROM devices WHERE fingerprint=?`, item.request.Fingerprint); got != 1 {
		t.Fatalf("devices with fingerprint=%d, want exactly one", got)
	}
	t.Log("--- PASS: consumed short code replay is rejected")
}

func TestDeviceFlowApprovalActivatesWithoutPoliciesAndStoresOnlyHMAC(t *testing.T) {
	clock := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	db := openBindDB(t)
	service := newTestService(t, db, func() time.Time { return clock })
	item := enroll(t, service, "192.0.2.13")

	var codeHash []byte
	if err := db.QueryRowContext(t.Context(), `SELECT code_hash FROM device_bind_requests WHERE id=?`, item.request.ID).Scan(&codeHash); err != nil {
		t.Fatalf("read code_hash: %v", err)
	}
	if len(codeHash) != 32 {
		t.Fatalf("code_hash length=%d, want 32", len(codeHash))
	}
	pepper := make([]byte, sha256.Size)
	if _, err := io.ReadFull(hkdf.New(sha256.New, bytes.Repeat([]byte{0x5a}, 32), nil, []byte(bindPepperInfo)), pepper); err != nil {
		t.Fatalf("derive expected bind pepper: %v", err)
	}
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(item.code))
	expected := mac.Sum(nil)
	if !hmac.Equal(codeHash, expected) {
		t.Fatalf("code_hash does not equal HMAC-SHA256(HKDF(KEK, %q), code): got=%s", bindPepperInfo, hex.EncodeToString(codeHash))
	}
	clear(pepper)
	clear(expected)
	for _, possiblePlaintext := range [][]byte{[]byte(item.code), []byte(item.code + "\x00"), []byte(fmt.Sprintf("%08d", 0))} {
		if bytes.Equal(codeHash, possiblePlaintext) {
			t.Fatalf("code_hash equals a plaintext representation of the code")
		}
	}
	columns, err := db.QueryContext(t.Context(), `PRAGMA table_info(device_bind_requests)`)
	if err != nil {
		t.Fatalf("inspect request columns: %v", err)
	}
	var names []string
	for columns.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("scan request column: %v", err)
		}
		names = append(names, name)
	}
	if err := columns.Close(); err != nil {
		t.Fatalf("close column rows: %v", err)
	}
	var hasPlainCodeColumn bool
	for _, name := range names {
		if name == "code" {
			hasPlainCodeColumn = true
		}
	}
	if hasPlainCodeColumn {
		t.Fatalf("request table unexpectedly has plaintext code column: %v", names)
	}
	if got := scalar(t, db, `SELECT count(*) FROM device_bind_requests WHERE id=? AND length(code_hash)=32`, item.request.ID); got != 1 {
		t.Fatalf("stored request count=%d, want 1", got)
	}
	if got := scalar(t, db, `SELECT count(*) FROM policies`); got != 0 {
		t.Fatalf("policies before approval=%d, want 0", got)
	}
	device, err := service.ApproveCode(t.Context(), item.code, item.ip, item.request.Fingerprint)
	if err != nil {
		t.Fatalf("ApproveCode: %v", err)
	}
	var status string
	if err := db.QueryRowContext(t.Context(), `SELECT status FROM devices WHERE id=?`, device.ID).Scan(&status); err != nil {
		t.Fatalf("read approved device: %v", err)
	}
	if status != "active" {
		t.Fatalf("approved device status=%q, want active", status)
	}
	if got := scalar(t, db, `SELECT count(*) FROM policies`); got != 0 {
		t.Fatalf("policies after approval=%d, want exactly 0", got)
	}
	t.Logf("device_bind_requests: status=approved code_hash_bytes=%d code_column=false", len(codeHash))
	t.Logf("policies: rows=%d", scalar(t, db, `SELECT count(*) FROM policies`))
	t.Log("--- PASS: approved device is active; no policies were created; only a 32-byte HMAC is persisted")
}

func TestUnregisteredMethodGateDefaultsToBindRequestOnly(t *testing.T) {
	if !AllowedMethod("BindRequest") {
		t.Fatal("BindRequest unexpectedly denied")
	}
	for _, method := range []string{"Ping", "DeviceStatus", "IssueShortToken", "ResolveRoute", "", "bindrequest"} {
		if AllowedMethod(method) {
			t.Errorf("unregistered method %q was allowed", method)
		}
		if err := RequireAllowedMethod(method); !errors.Is(err, protocol.ErrPermissionDenied) {
			t.Errorf("RequireAllowedMethod(%q)=%v, want PERMISSION_DENIED", method, err)
		}
	}
}

func TestBindRequestValidatesPeerAndChallengeSignature(t *testing.T) {
	clock := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	db := openBindDB(t)
	service := newTestService(t, db, func() time.Time { return clock })
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := identity.SPKIFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := service.IssueChallenge(t.Context(), "192.0.2.14", pub)
	if err != nil {
		t.Fatal(err)
	}
	payload := Payload{PubkeyEd25519: bytes.Clone(pub), Fingerprint: fingerprint, Hostname: "fixture", OS: "test", Arch: "test", Challenge: challenge, Signature: ed25519.Sign(private, []byte("different challenge"))}
	if _, _, err := service.BindRequest(t.Context(), "192.0.2.14", pub, payload); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("invalid signature error=%v, want ErrInvalidProof", err)
	}
}
