//go:build !windows

// 注意事项：加密文件也必须为 0600；已有文件不覆盖、符号链接不跟随。
// 无法满足权限约束时失败退出，不能通过放宽权限继续写入。
package identity

import (
	"os"
	"syscall"
)

func createOwnerOnlyFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
}

func checkOwnerOnlyFile(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return ErrInsecurePermissions
	}
	return nil
}
