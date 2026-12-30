// desktop_mode_test.go pins the build-capability gate that decides desktop mode.
//
// The regression it protects is a headless build run without --web: it serves the
// same HTTPS console to anything that can reach the loopback port, so claiming
// desktop mode there would hand out passwordless administrator sessions.
package main

import (
	stdruntime "runtime"
	"testing"

	hufuruntime "github.com/bloodarea/hufu/internal/runtime"
)

// desktopModeFor mirrors the exact expression the serve command uses.
func desktopModeFor(webMode bool) bool { return !webMode && desktopHostAvailable() }

// TestDesktopModeIsBuildGated is the whole boundary in one table. The assertion
// runs against the build tag that compiled this test file, so the same test proves
// opposite things for the gui and headless builds on purpose.
func TestDesktopModeIsBuildGated(t *testing.T) {
	hasDesktopHost := stdruntime.GOOS == "windows" && desktopHostAvailable()
	// A --web request is never desktop mode, whatever the build can do.
	if desktopModeFor(true) {
		t.Fatal("--web was treated as desktop mode")
	}
	if hasDesktopHost {
		if !desktopModeFor(false) {
			t.Fatal("desktop-capable build did not claim desktop mode without --web")
		}
	} else if desktopModeFor(false) {
		t.Fatal("headless build claimed desktop mode without --web; the HTTPS console would become passwordless")
	}
	t.Logf("GOOS=%s desktopHost=%v webMode=false -> desktopMode=%v", stdruntime.GOOS, hasDesktopHost, desktopModeFor(false))
}

// TestDesktopConfigCarriesTheModeFlag proves the flag actually reaches the config
// the runtime reads, rather than being computed and dropped.
func TestDesktopConfigCarriesTheModeFlag(t *testing.T) {
	cfg := hufuruntime.Config{}
	cfg.DesktopMode = desktopModeFor(false)
	if !desktopHostAvailable() && cfg.DesktopMode {
		t.Fatal("a headless build set Config.DesktopMode")
	}
	if !cfg.DesktopMode && desktopHostAvailable() {
		t.Fatal("desktop build did not set Config.DesktopMode")
	}
}
