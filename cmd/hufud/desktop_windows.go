//go:build windows && !nogui

// desktop_windows.go mounts the shared GUI host after both runtime listeners start.
// Tray actions carry no authentication: kill-switch callbacks navigate only; quitting must drain the runtime before process exit.
package main

import (
	"context"
	"errors"

	"github.com/bloodarea/hufu/internal/gui"
	"github.com/bloodarea/hufu/internal/runtime"
)

// desktopHostAvailable reports that this build links the native desktop host.
// Only that host may create the first administrator and open without a password.
func desktopHostAvailable() bool { return true }

func runDesktopOrWeb(ctx context.Context, service *runtime.Runtime) error {
	cfg := service.DesktopConfig()
	cfg.Context = ctx
	// The console offers a one-click enrollment so the operator need not copy the
	// access code into a terminal. Only the sibling hufu binary is ever run, with
	// connect and the code the server itself produced.
	var gate enrollment
	// The console must show the executable enrollment will actually use, so it
	// reflects a later operator choice instead of the value present at startup.
	cfg.CLIPath = func() string { return resolveCLI(ctx, service) }
	cfg.ChooseCLI = func() (string, string) {
		path, notice := promptForCLI()
		if path == "" {
			return "", notice
		}
		if err := saveCLIPath(ctx, service, path); err != nil {
			return "", "无法保存该路径：" + err.Error()
		}
		return path, "已保存，后续接入将使用该文件"
	}
	cfg.Enroll = func(code string) gui.EnrollResult {
		cliPath, examined := resolveCLIWithSearch(ctx, service)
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
