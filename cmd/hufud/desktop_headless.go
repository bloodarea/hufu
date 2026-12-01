//go:build !windows || nogui

// desktop_headless.go routes non-Windows and nogui builds to the same HTTPS web runtime.
// Keep this path free of Wails imports so signal-driven draining and loopback TLS work without a desktop host.
package main

import (
	"context"

	"github.com/bloodarea/hufu/internal/runtime"
)

func runDesktopOrWeb(ctx context.Context, service *runtime.Runtime) error {
	return service.Wait(ctx)
}
