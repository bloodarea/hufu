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

func runDesktopOrWeb(ctx context.Context, service *runtime.Runtime) error {
	cfg := service.DesktopConfig()
	cfg.Context = ctx
	err := gui.RunDesktop(cfg)
	if errors.Is(err, gui.ErrDesktopUnsupported) {
		return errors.New("hufud: desktop host unavailable; restart with --web")
	}
	return err
}
