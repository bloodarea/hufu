//go:build !windows

// admin_certificate_posix_test.go asserts exact 0600 permissions and rejects wider access.
// Windows permission coverage lives in the independent DACL tests.
package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func assertAdminCertificatePermissions(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("Admin private key permissions = %o, want 600", info.Mode().Perm())
	}
	t.Log("PASS: Admin private key mode 0600")
}

func TestAdminCertificateRejectsInsecurePOSIXPermissions(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrCreateAdminCertificate(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, adminCertificateFile)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateAdminCertificate(dir); !errors.Is(err, errAdminCertificatePermissions) {
		t.Fatalf("unsafe permissions must fail closed: %v", err)
	}
}
