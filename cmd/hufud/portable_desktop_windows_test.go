//go:build windows && !nogui && hufu_desktop_release && hufu_external_web

// Portable desktop default tests cover the Windows data-directory override.
package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bloodarea/hufu/internal/runtime"
)

func TestPortableDesktopDefaults(t *testing.T) {
	for _, key := range []string{"HUFU_DATA_DIR", "HUFU_ADMIN_ADDR", "HUFU_TUNNEL_ADDR"} {
		t.Setenv(key, "")
	}
	cfg := runtime.Config{DataDir: "old-default", AdminAddr: "127.0.0.1:8443", TunnelAddr: ":9443"}
	original := cfg
	if err := applyPortableDesktopDefaults(&cfg, false, ""); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != filepath.Join(filepath.Dir(exe), "data") || cfg.AdminAddr != "127.0.0.1:48443" || cfg.TunnelAddr != "127.0.0.1:49443" {
		t.Fatal("portable desktop defaults differ from the package launcher")
	}
	cfg = original
	if err := applyPortableDesktopDefaults(&cfg, true, ""); err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != original.DataDir || cfg.AdminAddr != original.AdminAddr || cfg.TunnelAddr != original.TunnelAddr {
		t.Fatal("headless defaults changed")
	}
	t.Setenv("HUFU_DATA_DIR", "chosen-data")
	t.Setenv("HUFU_ADMIN_ADDR", "127.0.0.1:31001")
	t.Setenv("HUFU_TUNNEL_ADDR", "127.0.0.1:31002")
	cfg = runtime.Config{DataDir: "chosen-data", AdminAddr: "127.0.0.1:31001", TunnelAddr: "127.0.0.1:31002"}
	if err := applyPortableDesktopDefaults(&cfg, false, ""); err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != "chosen-data" || cfg.AdminAddr != "127.0.0.1:31001" || cfg.TunnelAddr != "127.0.0.1:31002" {
		t.Fatal("explicit environment setting overwritten")
	}
	t.Setenv("HUFU_DATA_DIR", "")
	cfg.DataDir = "before-explicit-flag"
	if err := applyPortableDesktopDefaults(&cfg, false, "chosen-flag"); err != nil || cfg.DataDir != "before-explicit-flag" {
		t.Fatal("explicit --data-dir flag not left to the command")
	}
}
