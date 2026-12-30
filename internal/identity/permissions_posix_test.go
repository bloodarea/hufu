//go:build !windows

// 注意事项：POSIX 上必须实际检查 0600；不因内容已加密而放宽文件权限。
package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func assertEncryptedFilePermissions(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("encrypted file mode = %04o; want 0600", info.Mode().Perm())
	}
	t.Log("POSIX 权限验证：实际文件模式为 0600")
}

func TestPOSIXRejectsLoosePermissions(t *testing.T) {
	device := newTestDevice(t)
	path := filepath.Join(t.TempDir(), "device.key")
	passphrase := randomPassphrase(t)
	if _, err := SaveDevice(nil, "device-1", device, &EncryptedFileOptions{
		Confirmed: true, Path: path, Passphrase: passphrase,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadEncryptedFile(path, passphrase); !errors.Is(err, ErrInsecurePermissions) || got != nil {
		t.Fatal("group/world-readable identity file must be rejected")
	}
}
