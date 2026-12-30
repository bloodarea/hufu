//go:build !windows

// admin_certificate_posix.go requires 0600 at creation and on every reload.
// Do not repair permissive files silently or overwrite an existing HTTPS identity.
package runtime

import "os"

func createAdminTLSFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

func checkAdminTLSFile(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errAdminCertificatePermissions
	}
	return nil
}
