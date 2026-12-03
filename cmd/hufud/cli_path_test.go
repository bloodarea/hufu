// cli_path_test.go pins the validation that guards the operator's explicit CLI
// choice. This value is handed to a child process, so accepting a directory, a
// symlink, or an unrelated program would let a mis-selection execute the wrong
// binary.
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestValidateCLIPathAcceptsOnlyTheExpectedBinary covers the accept and reject
// cases that matter for a path feeding a spawned process.
func TestValidateCLIPathAcceptsOnlyTheExpectedBinary(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, candidateCLIName())
	if err := os.WriteFile(good, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validateCLIPath(good); err != nil {
		t.Fatalf("the expected binary name was rejected: %v", err)
	}

	// A directory must be refused: executing it is impossible and the error would
	// otherwise surface much later.
	if err := validateCLIPath(dir); err == nil {
		t.Fatal("a directory was accepted")
	}
	// A different program must be refused, so the operator cannot accidentally
	// point enrollment at an unrelated executable.
	other := filepath.Join(dir, "other-binary")
	if err := os.WriteFile(other, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validateCLIPath(other); err == nil {
		t.Fatal("a differently named file was accepted")
	}
	// Missing paths and blank input must be refused.
	if err := validateCLIPath(filepath.Join(dir, "absent", candidateCLIName())); err == nil {
		t.Fatal("a nonexistent path was accepted")
	}
	if err := validateCLIPath("   "); err == nil {
		t.Fatal("blank input was accepted")
	}
	// Control characters must be refused: they could split a path or confuse a
	// later consumer.
	if err := validateCLIPath(good + "\x00"); err == nil {
		t.Fatal("a path containing a NUL byte was accepted")
	}
	if err := validateCLIPath(good + "\r\n"); err == nil {
		t.Fatal("a path containing a newline was accepted")
	}
	// Leading or trailing spaces must also be refused rather than trimmed, so a
	// pasted value that differs from the real path is surfaced instead of guessed.
	if err := validateCLIPath("  " + good); err == nil {
		t.Fatal("a path with leading spaces was accepted")
	}
	t.Log("EVIDENCE: the expected binary name is accepted while a directory, a renamed file, a missing path, blank input and control characters are refused")
}

// TestValidateCLIPathRejectsSymlink proves a link is not followed, because the
// resolved target could be an unrelated program.
func TestValidateCLIPathRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs elevated rights on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, candidateCLIName())
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unavailable on this filesystem")
	}
	if err := validateCLIPath(link); err == nil {
		t.Fatal("a symlink was accepted; the resolved target could be an unrelated program")
	}
	t.Log("EVIDENCE: a symlink named like the CLI is refused because Lstat sees the link itself")
}

// TestReadCLIPathSettingIgnoresStaleChoice proves a remembered path that no
// longer validates is dropped rather than fatal: the operator may have moved or
// uninstalled the CLI, and that must not break enrollment.
func TestReadCLIPathSettingIgnoresStaleChoice(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, candidateCLIName())
	if err := os.WriteFile(stale, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Present and valid: returned.
	if got := readCLIPathSetting(func(string) (string, error) { return stale, nil }); got != stale {
		t.Fatalf("a valid stored path returned %q, want %q", got, stale)
	}
	// Removed after being stored: ignored, not fatal.
	if err := os.Remove(stale); err != nil {
		t.Fatal(err)
	}
	if got := readCLIPathSetting(func(string) (string, error) { return stale, nil }); got != "" {
		t.Fatalf("a stale stored path returned %q, want empty", got)
	}
	// No row at all: ignored.
	readErr := func(string) (string, error) { return "", os.ErrNotExist }
	if got := readCLIPathSetting(readErr); got != "" {
		t.Fatalf("a missing setting returned %q, want empty", got)
	}
	t.Log("EVIDENCE: a valid stored path is used, while a removed path and a missing row are ignored")
}
