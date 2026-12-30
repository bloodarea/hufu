//go:build !windows

// POSIX mode bits are authoritative here: 0600 with a re-read check is enough,
// and the check catches a filesystem that silently drops the mode.
package privatefile

import (
	"fmt"
	"os"
)

func harden(file *os.File) error {
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	return verify(file.Name())
}

func verify(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if got := info.Mode().Perm(); got != 0o600 {
		return fmt.Errorf("privatefile: permissions are %04o, want 0600", got)
	}
	return nil
}
