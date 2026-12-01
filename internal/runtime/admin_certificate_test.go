// admin_certificate_test.go verifies HTTPS key separation, pin stability and fail-closed persistence.
// Test keys are ephemeral; never print PEM/private material in failures.
package runtime

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/identity"
)

func TestAdminCertificateP256PersistsAcrossStarts(t *testing.T) {
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	var logs bytes.Buffer
	cfg.Logger = log.New(&logs, "", 0)
	var firstDER []byte
	var firstFingerprint string
	for i := 0; i < 2; i++ {
		service, err := Open(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = service.Shutdown(context.Background()) })
		leaf := service.adminCert.Leaf
		if leaf == nil {
			t.Fatal("Admin certificate Leaf missing")
		}
		key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() {
			t.Fatal("Admin certificate must use ECDSA P-256")
		}
		if _, ok := service.identity.Public().(ed25519.PublicKey); !ok {
			t.Fatal("Device identity must remain Ed25519")
		}
		tunnelLeaf, err := x509.ParseCertificate(service.cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := tunnelLeaf.PublicKey.(ed25519.PublicKey); !ok {
			t.Fatal("tunnel certificate must remain Ed25519")
		}
		want, err := identity.SPKIFingerprint(leaf.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		devicePin, err := service.identity.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		if service.SPKIFingerprint() != want || want == devicePin {
			t.Fatal("published SPKI must identify Admin HTTPS, independent of Device")
		}
		if i == 0 {
			firstDER, firstFingerprint = bytes.Clone(leaf.Raw), want
		} else if !bytes.Equal(firstDER, leaf.Raw) || firstFingerprint != want {
			t.Fatal("certificate/pin changed on restart")
		}
		if err := service.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := service.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want two startup logs, got %d", len(lines))
	}
	for _, line := range lines {
		if !strings.Contains(line, "SPKI="+firstFingerprint+" ") {
			t.Fatal("ready log must publish Admin HTTPS pin")
		}
		t.Log(line)
	}
	assertAdminCertificatePermissions(t, filepath.Join(cfg.DataDir, adminCertificateFile))
}

func TestAdminCertificateCorruptionDoesNotRotatePin(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrCreateAdminCertificate(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, adminCertificateFile)
	invalid := []byte("invalid certificate record")
	if err := os.WriteFile(path, invalid, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateAdminCertificate(dir); err == nil {
		t.Fatal("corrupt certificate must fail closed")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, invalid) {
		t.Fatal("corrupt certificate was overwritten")
	}
}

func TestAdminCertificateDoesNotOverwriteExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, adminCertificateFile)
	file, err := createAdminTLSFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := createAdminTLSFile(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing key must not be overwritten: %v", err)
	}
}
