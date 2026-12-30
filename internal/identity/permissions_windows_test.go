//go:build windows

// 注意事项：NTFS 使用 DACL 而非伪造 0600 权限断言；独立读取 OS 安全描述符。
// 受保护 DACL 必须只有当前用户一个允许项，不得继承其它主体的权限。
package identity

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func assertEncryptedFilePermissions(t *testing.T, path string) {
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
		t.Fatal("independent Windows permission read:", err)
	}
	if got.String() != want.String() {
		t.Fatal("Windows file does not have protected current-user-only DACL")
	}
	t.Log("Windows 权限验证：当前用户 owner-only 受保护 DACL、无其它主体/继承 ACE；此处验证 DACL 而非 Unix 0600")
}

func TestWindowsRejectsInheritedOrAdditionalAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "insecure.key")
	file, err := createOwnerOnlyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	for _, sddl := range []string{
		"D:P(A;;FA;;;" + sid + ")(A;;FR;;;WD)",
		"D:(A;;FA;;;" + sid + ")",
	} {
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
		if err := checkOwnerOnlyFile(file); err != ErrInsecurePermissions {
			t.Fatal("inherited or additional access must be rejected")
		}
	}
}
