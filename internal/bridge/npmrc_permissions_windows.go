//go:build windows

// Windows-specific npmrc hardening replaces inherited ACLs with a creator-only DACL; keep the security descriptor private so registry credentials are not shared.
package bridge

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows does not expose POSIX mode bits. Replace inherited permissions with
// a protected DACL granting full access only to the creating user, the Windows
// equivalent of a private 0600 temporary file.
func secureNPMRC(file *os.File) error {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := tokenUser.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	path, err := filepath.Abs(file.Name())
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return err
	}
	return verifyNPMRCPermissions(path)
}

func verifyNPMRCPermissions(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if dacl == nil || dacl.AceCount != 1 || control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("temporary npmrc DACL is not private")
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return err
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("temporary npmrc DACL contains a non-allow ACE")
		}
		if ace.Header.AceFlags != 0 {
			return fmt.Errorf("temporary npmrc DACL contains an inherited or inheritable ACE")
		}
		if ace.Mask != windows.ACCESS_MASK(0x001F01FF) {
			return fmt.Errorf("temporary npmrc DACL does not grant only required file access")
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if aceSID.String() != tokenUser.User.Sid.String() {
			return fmt.Errorf("temporary npmrc DACL grants access to a non-owner principal")
		}
	}
	return nil
}

func npmrcPermissionEvidence() string {
	return "protected DACL verified: exactly one allow ACE for current user SID, full file access, zero ACE flags/inheritance"
}
