//go:build windows && !nogui

// WebView2 profile tests cover fallback profile protection.
package gui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopProfileUsesPrivateFallbackWhenCacheUnavailable(t *testing.T) {
	base := t.TempDir()
	blocked := filepath.Join(base, "blocked-cache")
	if err := os.WriteFile(blocked, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", blocked)
	const origin = "https://127.0.0.1:38443"
	want := filepath.Join(base, "webview2-"+desktopInstanceID(origin))
	got, err := desktopProfile(origin, base)
	if err != nil || got != want {
		t.Fatalf("profile=%q err=%v, want isolated data-local profile", got, err)
	}
	got, err = desktopProfile(origin, base)
	if err != nil || got != want {
		t.Fatalf("verified existing private profile not reusable: %v", err)
	}
}

func TestDesktopProfileRejectsExistingUnprotectedFallback(t *testing.T) {
	base := t.TempDir()
	blocked := filepath.Join(base, "blocked-cache")
	if err := os.WriteFile(blocked, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", blocked)
	const origin = "https://127.0.0.1:38443"
	path := filepath.Join(base, "webview2-"+desktopInstanceID(origin))
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := desktopProfile(origin, base); err == nil || got != "" {
		t.Fatal("unprotected fallback must not be repaired or used")
	}
}
