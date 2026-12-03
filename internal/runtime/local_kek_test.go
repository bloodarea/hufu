// The default key source must be an owner-only file created once, never a
// silent regeneration, and never a TTY prompt a container cannot answer.
package runtime

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
)

var runtimeGOOS = runtime.GOOS

func TestLocalKEKFileIsCreatedOnceWithOwnerOnlyPermissions(t *testing.T) {
	dir := t.TempDir()
	path, err := ensureLocalKEKFile(filepath.Join(dir, localKEKFileName), 1)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := identity.CheckOwnerOnlyFile(file); err != nil {
		t.Fatalf("generated KEK file is not owner-only: %v", err)
	}
	info, err := file.Stat()
	if err != nil || info.Size() != secret.KEKSize {
		t.Fatalf("KEK size = %v", info)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A second call must reuse the file; regenerating would make every stored
	// envelope unreadable.
	if _, err := ensureLocalKEKFile(path, 1); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("existing local KEK file was overwritten")
	}
}

func TestLocalKEKFileRefusesWidenedPermissions(t *testing.T) {
	if runtimeGOOS == "windows" {
		t.Skip("POSIX mode bits are not the Windows policy")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, localKEKFileName)
	if _, err := ensureLocalKEKFile(path, 1); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureLocalKEKFile(path, 1); err == nil {
		t.Fatal("a world-readable KEK file was accepted")
	}
}

func TestLocalKEKFileRefusesToInventRotatedVersion(t *testing.T) {
	if _, err := ensureLocalKEKFile(filepath.Join(t.TempDir(), "kek-v2.bin"), 2); err == nil {
		t.Fatal("a missing rotated-version key was generated silently")
	}
}
