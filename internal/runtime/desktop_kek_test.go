// Desktop KEK rotation tests cover in-place service restart on the same listeners.
package runtime

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

func TestDesktopKEKRotationRestartsOnSameListeners(t *testing.T) {
	t.Setenv("HUFU_KEK_FILE", "")
	t.Setenv("HUFU_KEK", "")
	if err := os.Unsetenv("HUFU_KEK"); err != nil {
		t.Fatal(err)
	}
	cfg := desktopRuntimeConfig(t, true, nil)
	cfg.KeyProvider = nil
	cfg.CredentialWorker = &adminWireWorker{}
	desktop, err := StartDesktopService(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = desktop.Shutdown(context.Background()) })
	first := desktop.current
	origin, tunnel := first.AdminURL(), first.TunnelAddr()
	roots := x509.NewCertPool()
	roots.AddCert(first.adminCert.Leaf)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	t.Cleanup(client.CloseIdleConnections)

	session := func(r *Runtime) *adminWireClient {
		t.Helper()
		sid, csrf, err := admin.IssueSession(t.Context(), r.adminSessions, desktopAdminUsername, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		h, err := r.adminHandler(origin)
		if err != nil {
			t.Fatal(err)
		}
		return &adminWireClient{r: r, h: h, sid: sid, csrf: csrf}
	}
	call := func(s *adminWireClient, method, path string, forwarded bool, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, origin+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(s.sid)
		req.AddCookie(s.csrf)
		req.Header.Set("Origin", origin)
		req.Header.Set(admin.CSRFHeader, s.csrf.Value)
		if forwarded {
			req.Header.Set("Forwarded", "for=192.0.2.1")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s = %d, want %d", method, path, resp.StatusCode, want)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	const rotatePath = "/api/v1/settings/kek/rotate"
	rotate := func(s *adminWireClient, wantCode string, wantVersion uint32) *Runtime {
		t.Helper()
		s.step(t, true)
		call(s, http.MethodPost, rotatePath, false, http.StatusAccepted)
		select {
		case result := <-desktop.updates:
			if result.Code != wantCode || result.Version != wantVersion || result.RestartFailed {
				t.Fatalf("rotation returned %+v, want %s, version %d and a live service", result, wantCode, wantVersion)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("rotation did not finish")
		}
		var fresh *Runtime
		if !desktop.WithRuntime(func(r *Runtime) { fresh = r }) || fresh == s.r {
			t.Fatal("desktop did not replace the drained runtime")
		}
		if fresh.AdminURL() != origin || fresh.TunnelAddr() != tunnel || fresh.SPKIFingerprint() != first.SPKIFingerprint() || fresh.identity != first.identity {
			t.Fatal("restart changed the listener addresses or service identity")
		}
		call(s, http.MethodGet, "/api/v1/session", false, http.StatusUnauthorized)
		return fresh
	}

	s := session(first)
	call(s, http.MethodPost, rotatePath, false, http.StatusForbidden)
	s.step(t, true)
	call(s, http.MethodPost, rotatePath, true, http.StatusNotFound)
	pending, _ := s.pending(t)
	afterPending := rotate(s, "pending_bindings", 1)
	if _, err := afterPending.db.Exec(`UPDATE device_bind_requests SET status='rejected' WHERE id=?`, pending.ID); err != nil {
		t.Fatal(err)
	}

	lock, err := sqlite.TryAcquire(first.cfg.DatabasePath, sqlite.LockShared)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Release() })
	afterBusy := rotate(session(afterPending), "lock_busy", 1)
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}

	s = session(afterBusy)
	s.step(t, true)
	s.device(t, "rotation-device")
	provider, _ := s.provider(t, "rotation-provider")
	handle := []byte(wireSyntheticCredential(t))
	defer clear(handle)
	for _, test := range []struct{ kind, principal, purpose, status string }{
		{"short_token", provider, "revoke_handle", "revoke_pending"},
		{"vault_lease", "vault_lease", "credential", "active"},
	} {
		aad, err := secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(test.kind), secret.PrincipalID(test.principal), secret.Purpose(test.purpose), 1)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := secret.Encrypt(t.Context(), afterBusy.keys, aad, handle)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := afterBusy.db.Exec(`INSERT INTO active_credentials(id, credential_type, device_id, provider_id, resource,
			revoke_supported, dek_wrapped, dek_wrapped_nonce, handle_ciphertext, handle_nonce, issued_at, expires_at, status)
			VALUES(?, ?, 'rotation-device', ?, 'resource', 1, ?, ?, ?, ?, ?, ?, ?)`, test.kind, test.kind, provider,
			envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce, time.Now().Unix(), time.Now().Add(time.Hour).Unix(), test.status); err != nil {
			t.Fatal(err)
		}
	}
	staged := filepath.Join(first.cfg.DataDir, localKEKFileNameFor(2))
	stagedKey := randomKEK(t)
	defer clear(stagedKey)
	writeOwnerOnlyKey(t, staged, stagedKey)
	fresh := rotate(s, "rotated", 3)
	unchanged, err := secret.ReadKeyFile(staged, 2)
	if err != nil || !bytes.Equal(unchanged, stagedKey) {
		t.Fatal("rotation replaced or deleted an existing future key")
	}
	clear(unchanged)

	var view admin.SettingsView
	body := call(session(fresh), http.MethodGet, "/api/v1/settings", false, http.StatusOK)
	if err := json.Unmarshal(body, &view); err != nil || view.Security.KEKVersion != 3 || view.Security.KEKSource != kekSourceLocalFile || !view.Security.KEKRotationAvailable {
		t.Fatal("replacement runtime did not publish its current KEK status")
	}
	if _, err := fresh.passwordLogin().Reveal(t.Context(), desktopAdminUsername); err != nil {
		t.Fatal("replacement runtime cannot open the locally sealed admin credentials")
	}
	for _, test := range []struct{ kind, principal, purpose string }{
		{"short_token", provider, "revoke_handle"}, {"vault_lease", "vault_lease", "credential"},
	} {
		var envelope secret.Envelope
		if err := fresh.db.QueryRow(`SELECT kek_version, crypto_version, dek_wrapped, dek_wrapped_nonce, handle_ciphertext, handle_nonce
			FROM active_credentials WHERE id=?`, test.kind).Scan(&envelope.KEKVersion, &envelope.CryptoVersion,
			&envelope.WrappedDEK, &envelope.WrappedDEKNonce, &envelope.Ciphertext, &envelope.Nonce); err != nil || envelope.KEKVersion != 3 {
			t.Fatal("revocation handle was not rewrapped")
		}
		aad, err := secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(test.kind), secret.PrincipalID(test.principal), secret.Purpose(test.purpose), 3)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := secret.Decrypt(t.Context(), fresh.keys, aad, envelope)
		if err != nil || !bytes.Equal(loaded, handle) {
			t.Fatal("revocation handle is not usable after restart")
		}
		clear(loaded)
	}
	backups, err := filepath.Glob(filepath.Join(first.cfg.DataDir, "kek-rotation-*", "before-rotation.db"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("rotation should save exactly one snapshot, count=%d err=%v", len(backups), err)
	}
	db, err := sqlite.OpenExisting(t.Context(), backups[0], true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if audit := countRows(t, db, `SELECT count(*) FROM audit_logs WHERE action=?`, sqlite.KEKAuditAction); audit != 0 {
		t.Fatal("snapshot was made after the rotation")
	}
	if audit := countRows(t, fresh.db, `SELECT count(*) FROM audit_logs WHERE action=?`, sqlite.KEKAuditAction); audit != 1 {
		t.Fatal("rotation audit did not commit with the new key version")
	}
}
