// cli_path.go remembers a chosen hufu executable and validates it before use.
//
// Discovery prefers the binary shipped beside the desktop build, then a path the
// operator picked explicitly, then PATH. The explicit selection exists because a
// user may keep the CLI somewhere else, and silently running whichever hufu
// happens to be on PATH would be both surprising and hard to audit.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// cliPathSetting is the metadata row holding the operator's explicit choice.
// It lives in meta_config because that table already stores operator
// preferences and needs no schema change.
const cliPathSetting = "desktop.cli_path"

// candidateCLIName is the file the desktop looks for beside itself.
func candidateCLIName() string {
	if runtime.GOOS == "windows" {
		return "hufu.exe"
	}
	return "hufu"
}

// validateCLIPath accepts only an existing regular file whose name matches the
// expected executable. A directory, a symlink to somewhere unexpected, or an
// unrelated program must never be executed, because this path feeds a child
// process directly.
func validateCLIPath(path string) error {
	// Trailing whitespace is rejected rather than trimmed: trimming a newline
	// silently turns "hufu.exe\n" into a valid path, hiding a copy-paste error
	// that would otherwise select a different file than the operator pasted.
	if path == "" {
		return errors.New("未选择可执行文件")
	}
	if path != strings.TrimSpace(path) {
		return errors.New("路径首尾不得包含空白字符")
	}
	if len(path) > 4096 || strings.ContainsAny(path, "\x00\r\n") {
		return errors.New("路径无效")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return errors.New("无法读取该路径")
	}
	// Lstat reports symlinks; following one could run an unrelated binary.
	if !info.Mode().IsRegular() {
		return errors.New("必须是普通文件，不能是目录或链接")
	}
	if !strings.EqualFold(filepath.Base(path), candidateCLIName()) {
		return fmt.Errorf("文件名必须是 %s", candidateCLIName())
	}
	return nil
}

// readCLIPathSetting returns the stored explicit path, or "" when unset.
func readCLIPathSetting(read func(key string) (string, error)) string {
	value, err := read(cliPathSetting)
	if err != nil {
		return ""
	}
	if validateCLIPath(value) != nil {
		// A remembered path that no longer validates is ignored rather than fatal:
		// the operator may have uninstalled or moved the CLI.
		return ""
	}
	return value
}
