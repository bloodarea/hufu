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
	cliPath := locateCLI()
	cfg.Enroll = func(code string) gui.EnrollResult {
		if cliPath == "" {
			return gui.EnrollResult{Message: "本机未找到 hufu 命令行工具，请手动复制接入码后在终端执行"}
		}
		result := gate.start(func() enrollmentResult {
			return enrollViaCLI(ctx, cliPath, code, "")
		})
		return gui.EnrollResult{OK: result.OK, Message: describeEnrollment(result)}
	}
	err := gui.RunDesktop(cfg)
	if errors.Is(err, gui.ErrDesktopUnsupported) {
		return errors.New("hufud: desktop host unavailable; restart with --web")
	}
	return err
}
