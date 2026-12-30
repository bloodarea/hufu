//go:build !windows || nogui || !hufu_desktop_release

// Console builds already report command errors on stderr.
package main

import (
	"context"
	"github.com/bloodarea/hufu/internal/runtime"
)

func reportDesktopLaunchError(error) {}

func startDesktopServiceWithPortRecovery(ctx context.Context, cfg runtime.Config) (*runtime.DesktopService, error) {
	return runtime.StartDesktopService(ctx, cfg)
}
