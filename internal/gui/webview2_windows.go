//go:build windows && !nogui

// Runtime absence is handled before the first WebView is created. Never log native errors/URLs.
package gui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.org/x/sys/windows"
)

const webView2Download = "https://developer.microsoft.com/microsoft-edge/webview2/"

var procMessageBoxW = windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW")

func nativeNotice(title, body string, style uintptr) int {
	t, e := windows.UTF16PtrFromString(title)
	if e != nil {
		return 0
	}
	b, e := windows.UTF16PtrFromString(body)
	if e != nil {
		return 0
	}
	result, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(b)), uintptr(unsafe.Pointer(t)), style|0x10000|0x40000)
	return int(result)
}
func openDesktopExternal(raw, origin string) {
	if external, ok := desktopExternalURL(raw, origin); ok {
		_ = windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), windows.StringToUTF16Ptr(external), nil, nil, windows.SW_SHOWNORMAL)
	}
}

func webView2Missing(info map[string]any) bool {
	value, ok := info["WebView2"]
	version, valid := value.(string)
	return ok && (!valid || version == "")
}
func webView2Check(app *application.App) bool {
	if os.Getenv("HUFU_DESKTOP_WEBVIEW2_MISSING") != "1" && !webView2Missing(app.Env.Info().PlatformInfo) {
		return true
	}
	if nativeNotice("Hufu 需要 WebView2", "Hufu 桌面窗口需要 Microsoft Edge WebView2 Runtime。\r\n\r\n请安装运行时，或使用 hufud serve --web 在浏览器中打开控制台。\r\n\r\n现在打开微软官方下载页面吗？", 0x4|0x10) == 6 {
		_ = windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), windows.StringToUTF16Ptr(webView2Download), nil, nil, windows.SW_SHOWNORMAL)
	}
	return false
}
func desktopInstanceID(origin string) string {
	sum := sha256.Sum256([]byte(origin))
	return "hufu-" + hex.EncodeToString(sum[:12])
}
func desktopProfile(origin, fallbackBase string) (string, error) {
	if dir, e := os.UserCacheDir(); e == nil {
		profile := filepath.Join(dir, "Hufu", "WebView2", desktopInstanceID(origin))
		if e = os.MkdirAll(profile, 0700); e == nil {
			return profile, nil
		}
	}
	// A portable executable can have permission to write its own selected
	// data directory, but not the separate user cache. Never silently fall
	// back to a shared or world-accessible Chromium profile.
	if fallbackBase != "" {
		profile := filepath.Join(fallbackBase, "webview2-"+desktopInstanceID(origin))
		if e := privateDesktopProfile(profile); e == nil {
			return profile, nil
		}
	}
	return "", ErrDesktopProfileUnavailable
}

// privateDesktopProfile creates a protected user-only inheritable DACL before
// any WebView2 cookies or browser state are written. Existing profiles must
// already satisfy that policy; do not repair or traverse an arbitrary path.
func privateDesktopProfile(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err = windows.CreateDirectory(name, &attrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	flags, err := windows.GetFileAttributes(name)
	if err != nil || flags&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || flags&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrDesktopProfileUnavailable
	}
	got, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	control, _, err := got.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return ErrDesktopProfileUnavailable
	}
	owner, _, err := got.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return ErrDesktopProfileUnavailable
	}
	acl, _, err := got.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return ErrDesktopProfileUnavailable
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err = windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		ace.Header.AceFlags != 3 || ace.Mask != windows.ACCESS_MASK(0x001f01ff) ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid) {
		return ErrDesktopProfileUnavailable
	}
	return nil
}
func instanceHeld(id string) bool {
	h, e := windows.OpenMutex(windows.SYNCHRONIZE, false, windows.StringToUTF16Ptr("wails-app-"+id+"-sim"))
	if e != nil {
		return false
	}
	_ = windows.CloseHandle(h)
	return true
}

// A stale file is harmless. A sharing violation means the live WebView2 profile is held.
func webView2Free(dir string) bool {
	f, e := os.OpenFile(filepath.Join(dir, "EBWebView", "lockfile"), os.O_RDWR, 0)
	if e != nil {
		return errors.Is(e, os.ErrNotExist)
	}
	_ = f.Close()
	return true
}
func awaitWebView2Profile(ctx context.Context, free func() bool, max time.Duration) bool {
	if free() {
		return true
	}
	timer := time.NewTimer(max)
	defer timer.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		case <-ticker.C:
			if free() {
				return true
			}
		}
	}
}
func prepareWebView2Profile(dir, id string) error {
	if instanceHeld(id) {
		return nil
	} // Wails forwards to the live instance instead of waiting on its lock.
	if !awaitWebView2Profile(context.Background(), func() bool { return webView2Free(dir) }, 30*time.Second) {
		nativeNotice("Hufu 已在运行或正在退出", "WebView2 配置目录仍由另一个进程使用。\r\n\r\n请关闭此前的 Hufu 实例，稍后重试；也可使用 --web 模式。", 0x10)
		return ErrWebView2ProfileBusy
	}
	return nil
}
