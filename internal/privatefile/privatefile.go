// Package privatefile creates files that only the current user can read.
//
// Windows ignores POSIX mode bits: a file created with 0600 still gets a 0666
// DACL inherited from its parent, and os.Chmod is a no-op there. This package
// therefore replaces the inherited ACL with a protected creator-only DACL on
// Windows while keeping the simple mode check on Unix, and it verifies the result
// after creation so a caller learns that hardening failed instead of assuming it
// worked.
//
// 注意事项：遵循 AGENTS.md > .agents/skills/ > 文件头注释；凭据文件必须由本包
// 创建；创建后必须验证，不可仅依赖 0600 模式位。
package privatefile

import (
	"fmt"
	"os"
	"path/filepath"
)

// Create writes content to path with creator-only permissions. It refuses to
// overwrite an existing file (O_EXCL) so a caller cannot silently replace a file
// another process is already using, and it returns an error if the resulting
// permissions are not private.
func Create(path string, content []byte) error {
	if path == "" {
		return fmt.Errorf("privatefile: empty path")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(content); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	// Harden after the write: on Windows the DACL is applied to the named file,
	// and re-applying it while the handle is open is unnecessary.
	return Harden(file)
}

// Harden restricts an already-open file to its creator and verifies the result.
func Harden(file *os.File) error {
	if file == nil {
		return fmt.Errorf("privatefile: nil file")
	}
	return harden(file)
}

// Verify reports whether path is readable only by its creator.
func Verify(path string) error {
	if path == "" {
		return fmt.Errorf("privatefile: empty path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	return verify(abs)
}
