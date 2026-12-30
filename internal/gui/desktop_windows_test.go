//go:build windows && !nogui

// Windows desktop tests verify WebView2 runtime/profile locking, read-only tray status, and idempotent graceful shutdown; they require an interactive Windows session and must not hide failures with skips.
package gui

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWebView2MissingRuntimeDetection(t *testing.T) {
	if !webView2Missing(map[string]any{"WebView2": ""}) {
		t.Fatal("missing version accepted")
	}
	if webView2Missing(map[string]any{"WebView2": "123.0"}) {
		t.Fatal("installed version rejected")
	}
	if webView2Missing(nil) {
		t.Fatal("unknown platform data treated as missing")
	}
}
func TestWebView2LiveProfileLockAndRelease(t *testing.T) {
	dir := t.TempDir()
	if !webView2Free(dir) {
		t.Fatal("missing profile not free")
	}
	nested := filepath.Join(dir, "EBWebView")
	if e := os.Mkdir(nested, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(nested, "lockfile")
	f, e := os.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	_ = f.Close()
	h, e := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		t.Fatal(e)
	}
	if webView2Free(dir) {
		_ = windows.CloseHandle(h)
		t.Fatal("exclusive profile lock ignored")
	}
	if awaitWebView2Profile(t.Context(), func() bool { return webView2Free(dir) }, 10*time.Millisecond) {
		_ = windows.CloseHandle(h)
		t.Fatal("busy profile accepted")
	}
	if e = windows.CloseHandle(h); e != nil {
		t.Fatal(e)
	}
	if !awaitWebView2Profile(t.Context(), func() bool { return webView2Free(dir) }, time.Second) {
		t.Fatal("released profile remained busy")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if awaitWebView2Profile(ctx, func() bool { return false }, time.Second) {
		t.Fatal("cancelled wait succeeded")
	}
}
func TestTrayIconsReflectReadOnlyState(t *testing.T) {
	seen := map[string]bool{}
	for _, state := range []TrayStatus{Normal, PendingApproval, KillSwitch} {
		data := trayIcon(state)
		if seen[string(data)] {
			t.Fatal("state icons identical")
		}
		seen[string(data)] = true
		img, e := png.Decode(bytes.NewReader(data))
		if e != nil || img.Bounds().Dx() != 32 {
			t.Fatal("invalid tray icon")
		}
	}
}
func TestGracefulQuitCallbackOnceAndFailureRetry(t *testing.T) {
	calls := 0
	s := &desktopShell{cfg: DesktopConfig{OnQuit: func() error { calls++; return nil }}}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.drain() }()
	}
	wg.Wait()
	if calls != 1 || !s.drained.Load() {
		t.Fatalf("shutdown count=%d", calls)
	}
	failed := &desktopShell{cfg: DesktopConfig{OnQuit: func() error { return errors.New("synthetic failure") }}}
	if failed.drain() == nil || failed.drained.Load() {
		t.Fatal("failed drain permitted termination")
	}
	failed.cfg.OnQuit = nil
	if e := failed.drain(); e != nil || !failed.drained.Load() {
		t.Fatal("retry after failure failed")
	}
	empty := &desktopShell{}
	if e := empty.drain(); e != nil {
		t.Fatal("nil shutdown callback panicked or failed")
	}
	empty.toggleKillSwitch() // nil callbacks are unavailable, no business mutation or panic.
}

func TestCloseOnlyHidesWhenNativeTrayIsRegistered(t *testing.T) {
	for _, tc := range []struct{ native, registered, want bool }{
		{true, false, false}, {true, true, true}, {false, false, true},
	} {
		if got := shouldHideToTray(tc.native, tc.registered); got != tc.want {
			t.Fatalf("native=%v registered=%v hide=%v want=%v", tc.native, tc.registered, got, tc.want)
		}
	}
}
