//go:build windows && !nogui

// desktop_windows.go mounts the shared GUI host after both runtime listeners start.
// Tray actions carry no authentication: kill-switch callbacks navigate only; quitting must drain the runtime before process exit.
package main

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/bloodarea/hufu/internal/gui"
	"github.com/bloodarea/hufu/internal/runtime"
	"github.com/bloodarea/hufu/internal/update"
)

// desktopHostAvailable reports that this build links the native desktop host.
// Only that host may create the first administrator and open without a password.
func desktopHostAvailable() bool { return true }

func desktopBackgroundRequested() bool {
	switch strings.TrimSpace(strings.ToLower(os.Getenv("HUFU_DESKTOP_BACKGROUND"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func runDesktop(ctx context.Context, service *runtime.DesktopService) error {
	cfg := service.DesktopConfig()
	cfg.OnReady = update.MarkReady
	// HUFU_DESKTOP_BACKGROUND creates the window hidden and out of the taskbar.
	// Debugging and scripted driving use it so the run neither steals focus nor
	// rearranges the operator's desktop; the console, the IPC channel and the
	// tray still work, only the visible window is absent.
	cfg.Background = desktopBackgroundRequested()
	// The console offers a one-click enrollment so the operator need not copy the
	// access code into a terminal. Only the sibling hufu binary is ever run, with
	// connect and the code the server itself produced.
	var gate enrollment
	// The console must show the executable enrollment will actually use, so it
	// reflects a later operator choice instead of the value present at startup.
	cfg.CLIPath = func() string {
		var path string
		service.WithRuntime(func(r *runtime.Runtime) { path = resolveCLI(ctx, r) })
		return path
	}
	cfg.ChooseCLI = func() (string, string) {
		path, notice := promptForCLI()
		if path == "" {
			return "", notice
		}
		var err error
		if !service.WithRuntime(func(r *runtime.Runtime) { err = saveCLIPath(ctx, r, path) }) {
			return "", "服务暂不可用，请稍后重试"
		}
		if err != nil {
			return "", "无法保存该路径：" + err.Error()
		}
		return path, "已保存，后续接入将使用该文件"
	}
	cfg.Enroll = func(code string) gui.EnrollResult {
		var cliPath string
		var examined []string
		if !service.WithRuntime(func(r *runtime.Runtime) { cliPath, examined = resolveCLIWithSearch(ctx, r) }) {
			return gui.EnrollResult{Message: "服务暂不可用，请稍后重试"}
		}
		if cliPath == "" {
			return gui.EnrollResult{Message: "本机未找到 hufu 命令行工具（已搜索：" + describeDiscovery(examined) + "）。请点「选择 CLI 路径」指定，或手动复制接入码"}
		}
		result := gate.start(func() enrollmentResult {
			return enrollViaCLI(ctx, cliPath, code, "")
		})
		return gui.EnrollResult{OK: result.OK, Message: describeEnrollment(result), ApprovalCode: result.ApprovalCode}
	}
	err := gui.RunDesktop(cfg)
	if errors.Is(err, gui.ErrDesktopUnsupported) {
		return errors.New("hufud: desktop host unavailable; restart with --web")
	}
	return err
}

func traceDesktopStartup(stage string) { gui.DesktopStartupTrace(stage) }
