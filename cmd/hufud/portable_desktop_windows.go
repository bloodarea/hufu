//go:build windows && !nogui && hufu_desktop_release && hufu_external_web

// Portable Windows builds point the desktop at its own data directory by default.
package main

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/bloodarea/hufu/internal/runtime"
)

// The loose Windows desktop executable is a relocatable application. Bare
// launches must use the installation's own database and loopback-only ports,
// exactly as its launcher does. A deliberate CLI flag or environment variable
// still takes precedence; --web preserves the ordinary headless defaults.
func applyPortableDesktopDefaults(cfg *runtime.Config, webMode bool, explicitDataDir string) error {
	if webMode {
		return nil
	}
	if explicitDataDir == "" && os.Getenv("HUFU_DATA_DIR") == "" {
		exe, err := os.Executable()
		if err != nil {
			return errors.New("desktop: cannot locate the portable installation directory")
		}
		cfg.DataDir = filepath.Join(filepath.Dir(exe), "data")
	}
	if os.Getenv("HUFU_ADMIN_ADDR") == "" {
		cfg.AdminAddr = "127.0.0.1:48443"
	}
	if os.Getenv("HUFU_TUNNEL_ADDR") == "" {
		cfg.TunnelAddr = "127.0.0.1:49443"
	}
	return nil
}
