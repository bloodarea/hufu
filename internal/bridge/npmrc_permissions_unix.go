//go:build !windows

// Unix-specific npmrc hardening enforces private 0600 permissions and verifies them after creation; changing this may expose registry credentials to other users.
package bridge

import (
	"fmt"
	"os"
)

func secureNPMRC(file *os.File) error {
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	return verifyNPMRCPermissions(file.Name())
}

func verifyNPMRCPermissions(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if got := info.Mode().Perm(); got != 0o600 {
		return fmt.Errorf("permissions are %04o, want 0600", got)
	}
	return nil
}

func npmrcPermissionEvidence() string { return "POSIX mode 0600 verified" }
