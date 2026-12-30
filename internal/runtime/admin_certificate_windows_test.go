//go:build windows

// admin_certificate_windows_test.go independently reads the protected DACL and tests rejection.
// Permission checks use Windows security descriptors, never Unix mode bits on NTFS.
package runtime

import (
	"errors"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func assertAdminCertificatePermissions(t *testing.T, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	want, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	got, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != want.String() {
		t.Fatal("Admin private key must have protected current-user-only DACL")
	}
	t.Log("PASS: protected owner-only Windows DACL; exactly one current-user full-access ACE, no inherited ACEs")
}

func TestAdminCertificateRejectsInsecureWindowsDACL(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrCreateAdminCertificate(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, adminCertificateFile)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	for _, sddl := range []string{"D:P(A;;FA;;;" + sid + ")(A;;FR;;;WD)", "D:(A;;FA;;;" + sid + ")"} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		acl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
		if sddl[2] != 'P' {
			flags = windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, nil, nil, acl, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := loadOrCreateAdminCertificate(dir); !errors.Is(err, errAdminCertificatePermissions) {
			t.Fatalf("unsafe DACL must fail closed: %v", err)
		}
	}
}

func TestAdminCertificateAcceptsEquivalentProtectedDACL(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrCreateAdminCertificate(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, adminCertificateFile)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:PAI(A;;FA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	set := windows.NewLazySystemDLL("advapi32.dll").NewProc("SetFileSecurityW")
	ok, _, winerr := set.Call(uintptr(unsafe.Pointer(name)), uintptr(windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION), uintptr(unsafe.Pointer(sd)))
	if ok == 0 {
		t.Fatal(winerr)
	}
	got, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := got.Control()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Windows persisted descriptor control flags: 0x%x", control)
	if _, err := loadOrCreateAdminCertificate(dir); err != nil {
		t.Fatalf("equivalent protected owner-only ACL rejected: %v", err)
	}
}
