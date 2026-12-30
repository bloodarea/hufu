//go:build windows

// admin_certificate_windows.go creates the protected DACL before writing key material.
// Windows Chmod cannot enforce 0600; verify current-user-only access on the open handle.
package runtime

import (
	"os"
	"unsafe"

	"github.com/bloodarea/hufu/internal/identity"
	"golang.org/x/sys/windows"
)

func adminTLSDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	return windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
}

func createAdminTLSFile(path string) (*os.File, error) {
	sd, err := adminTLSDescriptor()
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		windows.FILE_SHARE_READ, &attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

func checkAdminTLSFile(file *os.File) error {
	// Compare the actual protected owner-only ACL rather than its serialized
	// SDDL. Windows may set SE_DACL_AUTO_INHERITED even on a protected
	// ACL with exactly one explicit owner ACE during label propagation.
	// The shared validator still rejects any additional/inherited access,
	// wrong owner, unprotected ACL, or non-regular file.
	if err := identity.CheckOwnerOnlyFile(file); err != nil {
		return errAdminCertificatePermissions
	}
	return nil
}
