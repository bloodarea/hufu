// runtime_test.go verifies actual service assembly, TLS 1.3 Admin routes, embedded assets, fail-closed state and graceful shutdown.
// Test identities and keys are synthetic and scoped to temporary directories; TLS verification is disabled only for the generated loopback certificate.
package runtime

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
)

type testKeys struct{ key []byte }

func (k testKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, secret.ErrUnsupportedKeyVersion
	}
	return append([]byte(nil), k.key...), nil
}

type testIdentityStore struct {
	mu          sync.Mutex
	values      map[string][]byte
	unavailable bool
}

func (s *testIdentityStore) Set(account string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unavailable {
		return identity.ErrSecureStoreUnavailable
	}
	if s.values == nil {
		s.values = make(map[string][]byte)
	}
	s.values[account] = append([]byte(nil), data...)
	return nil
}

func (s *testIdentityStore) Get(account string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unavailable {
		return nil, identity.ErrSecureStoreUnavailable
	}
	value, ok := s.values[account]
	if !ok {
		return nil, identity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func runtimeTestConfig(t *testing.T, store identity.SecureStore) Config {
	t.Helper()
	return Config{
		DataDir: t.TempDir(), AdminAddr: "127.0.0.1:0", TunnelAddr: "127.0.0.1:0",
		KeyProvider:   testKeys{key: make([]byte, secret.KEKSize)},
		IdentityStore: store,
		Assets:        fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html><html><title>Runtime test</title><main id=\"root\"></main></html>")}},
		Logger:        log.New(io.Discard, "", 0), DrainTimeout: 2 * time.Second,
	}
}

func TestStartServesCSRFAndEmbeddedIndexThenShutsDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service, err := Open(ctx, runtimeTestConfig(t, &testIdentityStore{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Start(ctx); err != nil {
		_ = service.Shutdown(context.Background())
		t.Fatal(err)
	}

	parsed, err := url.Parse(service.AdminURL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // Self-signed local runtime certificate is the behavior under test.
	csrf, err := client.Get(service.AdminURL() + "/api/v1/auth/csrf")
	if err != nil {
		t.Fatal(err)
	}
	if csrf.StatusCode != http.StatusNoContent || csrf.TLS == nil || csrf.TLS.Version != tls.VersionTLS13 {
		_ = csrf.Body.Close()
		t.Fatalf("csrf response status=%d TLS=%v", csrf.StatusCode, csrf.TLS)
	}
	var csrfCookie *http.Cookie
	for _, cookie := range csrf.Cookies() {
		if cookie.Name == "__Host-hufu_admin_csrf" && cookie.Secure && cookie.Path == "/" {
			csrfCookie = cookie
		}
	}
	_ = csrf.Body.Close()
	if csrfCookie == nil {
		t.Fatal("CSRF bootstrap cookie missing or insecure")
	}

	response, err := client.Get(service.AdminURL() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "<title>Runtime test</title>") {
		t.Fatalf("home response status=%d body=%q", response.StatusCode, body)
	}

	request, err := http.NewRequest(http.MethodPut, service.AdminURL()+"/api/v1/kill-switch", strings.NewReader(`{"enabled":true}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", parsed.Scheme+"://"+parsed.Host)
	request.AddCookie(csrfCookie)
	request.Header.Set("X-CSRF-Token", csrfCookie.Value)
	denied, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if denied.StatusCode != http.StatusUnauthorized && denied.StatusCode != http.StatusForbidden {
		_ = denied.Body.Close()
		t.Fatalf("unauthenticated kill-switch PUT status=%d", denied.StatusCode)
	}
	_ = denied.Body.Close()
	if err := service.OnKillSwitch(true); err != nil {
		t.Fatal(err)
	}
	if enabled, err := service.KillSwitchEnabled(ctx); err != nil || enabled {
		t.Fatalf("tray navigation changed kill switch: enabled=%t err=%v", enabled, err)
	}

	cancel()
	if err := service.Wait(ctx); err != nil {
		t.Fatalf("graceful Wait: %v", err)
	}
	_, port, _ := net.SplitHostPort(parsed.Host)
	address := net.JoinHostPort(parsed.Hostname(), port)
	conn, dialErr := net.DialTimeout("tcp", address, 150*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		t.Fatal("Admin listener still accepts connections after shutdown")
	}
}

func TestOpenFailsWithExplicitIdentityStorageGuidance(t *testing.T) {
	store := &testIdentityStore{unavailable: true}
	cfg := runtimeTestConfig(t, store)
	_, err := Open(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), identity.SecureStorageUnavailableMessage) {
		t.Fatalf("expected secure-storage guidance, got %v", err)
	}
}

func TestKillSwitchReadFailsClosedOnInvalidValue(t *testing.T) {
	service, err := OpenControlPlane(context.Background(), runtimeTestConfig(t, &testIdentityStore{}))
	if err != nil {
		t.Fatal(err)
	}
	defer service.Shutdown(context.Background())
	if _, err := service.db.Exec(`INSERT INTO meta_config(key,value,updated_at) VALUES('global_kill_switch','unknown',?)`, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	enabled, err := service.KillSwitchEnabled(context.Background())
	if !enabled || err == nil || errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("invalid persisted value must be treated as enabled/failed closed: enabled=%t err=%v", enabled, err)
	}
}
