//go:build windows && !nogui && hufu_desktop_release

// The packaged GUI executable has no Explorer console. Native launches,
// including shortcuts with explicit serve flags, show only fixed diagnostics.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/gui"
	"github.com/bloodarea/hufu/internal/runtime"
	"github.com/bloodarea/hufu/web"
	"golang.org/x/sys/windows"
)

func reportDesktopLaunchError(err error) {
	if desktopServeLaunch(os.Args[1:]) {
		// No platform credentials are logged. Startup errors are bounded and
		// stored alongside the local application's data for GUI troubleshooting.
		if exe, e := os.Executable(); e == nil {
			path := filepath.Join(filepath.Dir(exe), "data", "startup.log")
			info, statErr := os.Lstat(path)
			if os.IsNotExist(statErr) || (statErr == nil && info.Mode().IsRegular()) {
				if f, openErr := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); openErr == nil {
					detail := strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
					if len(detail) > 600 {
						detail = detail[:600]
					}
					_, _ = fmt.Fprintf(f, "%s PID=%d startup-error=%s\n", time.Now().Format(time.RFC3339), os.Getpid(), detail)
					_ = f.Close()
				}
			}
		}
	}

	if desktopBackgroundRequested() || !desktopServeLaunch(os.Args[1:]) {
		return
	}
	message := desktopLaunchErrorMessage(err)
	if message == "" {
		return
	}
	_, _ = windows.MessageBox(0, windows.StringToUTF16Ptr(message),
		windows.StringToUTF16Ptr("Hufu 桌面版"), windows.MB_OK|windows.MB_ICONERROR|windows.MB_SETFOREGROUND)
}

// desktopServeLaunch classifies the normal GUI entry point, including
// shortcuts that supply a separate data directory. Never interrupt operator
// commands or headless Web mode with a native message box.
func desktopServeLaunch(args []string) bool {
	args = serveArgs(args)
	if len(args) == 0 || args[0] != "serve" {
		return false
	}
	for _, arg := range args[1:] {
		if arg == "--web" || arg == "--web=true" || arg == "--web=1" || arg == "--help" || arg == "-h" {
			return false
		}
	}
	return true
}

func desktopLaunchErrorMessage(err error) string {
	switch {
	case errors.Is(err, errPortRecoveryHandled):
		return "" // The interactive decision or diagnostic was already shown.
	case errors.Is(err, web.ErrExternalAssets):
		return "\u864e\u7b26\u7f3a\u5c11\u524d\u7aef\u8d44\u6e90\u3002\u8bf7\u4fdd\u6301 resources/web \u76ee\u5f55\u4e0e EXE \u5728\u540c\u4e00\u4e2a\u6587\u4ef6\u5939\uff0c\u4e0d\u8981\u53ea\u590d\u5236 EXE\u3002"
	case errors.Is(err, gui.ErrWebView2Missing), errors.Is(err, gui.ErrWebView2ProfileBusy):
		// The WebView2 host already showed the specific problem.
		return ""
	case errors.Is(err, gui.ErrDesktopProfileUnavailable):
		return "Hufu \u65e0\u6cd5\u521b\u5efa\u5f53\u524d\u7528\u6237\u4e13\u7528\u7684 WebView2 \u6d4f\u89c8\u5668\u914d\u7f6e\u76ee\u5f55\u3002\u8bf7\u68c0\u67e5\u7528\u6237\u7f13\u5b58\u4e0e\u864e\u7b26\u6570\u636e\u76ee\u5f55\u7684\u5199\u5165\u6743\u9650\uff0c\u6216\u4f7f\u7528 Web \u7248\u3002"
	case errors.Is(err, windows.WSAEADDRINUSE):
		return "Hufu 无法启动，因为所需端口已被占用。请关闭正在使用这些端口的 Hufu 实例或其他程序，然后重试。请确认本版本使用的回环端口。"
	case errors.Is(err, runtime.ErrKEKVersionConflict), errors.Is(err, runtime.ErrKEKAuthorityUnavailable):
		return "Hufu 无法打开服务数据。请检查当前加密密钥的配置和文件权限，然后重试。请保留现有密钥文件。"
	default:
		return "Hufu 桌面版遇到错误。请检查数据目录的访问权限以及 WebView2 Runtime 是否已安装。\r\n\r\n可在 PowerShell 中运行 .\\hufud-desktop.exe serve 2>&1 | Out-Host 查看详细错误。"
	}
}
