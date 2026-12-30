// A credential file is only private if the guarantee is verified, not assumed.
// Windows in particular ignores POSIX mode bits, so this package must actively
// restrict the DACL and report failure when it cannot.
package privatefile_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bloodarea/hufu/internal/privatefile"
)

func TestCreateRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := privatefile.Create(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	// A second create must fail: replacing a file another process may hold would
	// silently swap its credential.
	if err := privatefile.Create(path, []byte("second")); err == nil {
		t.Fatal("Create overwrote an existing file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "first" {
		t.Fatalf("content = %q, want the original value", raw)
	}
}

func TestCreatedFileIsCreatorOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := privatefile.Create(path, []byte("value")); err != nil {
		t.Fatal(err)
	}
	if err := privatefile.Verify(path); err != nil {
		t.Fatalf("a freshly created file failed its own permission check: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("mode = %o, want 600", perm)
		}
	}
	// Windows reports 0666 from Mode() because the DACL carries the real grant; the
	// verified ACL above is the guarantee that matters there.
}

func TestVerifyRejectsLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows permissions are DACL-based; the Unix branch owns this case")
	}
	path := filepath.Join(t.TempDir(), "loose")
	if err := os.WriteFile(path, []byte("value"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := privatefile.Verify(path); err == nil {
		t.Fatal("Verify accepted a world-readable file")
	}
}

func TestCreateEmptyPathIsRejected(t *testing.T) {
	if err := privatefile.Create("", []byte("value")); err == nil {
		t.Fatal("Create accepted an empty path")
	}
	if err := privatefile.Verify(""); err == nil {
		t.Fatal("Verify accepted an empty path")
	}
}
