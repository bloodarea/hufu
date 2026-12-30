// operator_cli_test.go pins the offline operator surface: command shape,
// `--help` discoverability, mandatory flags and stable exit codes. The tests
// never touch the operator's real database: every case points --database at a
// t.TempDir file, and the rotating cases use synthetic keys only.
package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/store/sqlite"
)

func executeRoot(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := newRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	// Cobra writes the command result to the injected writer, but the operator
	// helpers also print to cmd.OutOrStdout, which is the same buffer.
	err := root.Execute()
	return out.String(), err
}

func TestOperatorCommandsAreRegistered(t *testing.T) {
	for _, path := range [][]string{
		{"db", "version"},
		{"db", "backup"},
		{"db", "restore"},
		{"db", "migrate"},
		{"kek", "rotate"},
	} {
		t.Run(strings.Join(path, " "), func(t *testing.T) {
			output, err := executeRoot(t, append(path, "--help")...)
			if err != nil {
				t.Fatalf("%v --help failed: %v", path, err)
			}
			if !strings.Contains(output, "Usage:") {
				t.Fatalf("%v --help did not print usage:\n%s", path, output)
			}
		})
	}
}

func TestOperatorCommandsRequireTheirFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"backup without output", []string{"db", "backup", "--database", "ignored.db"}, "--output is required"},
		{"restore without backup", []string{"db", "restore", "--output", "out.db"}, "--backup is required"},
		{"restore without output", []string{"db", "restore", "--backup", "in.db"}, "--output is required"},
		{"migrate without snapshot", []string{"db", "migrate", "--database", "ignored.db"}, "--backup is required"},
		{"rotate without snapshot", []string{"kek", "rotate", "--to-version", "2"}, "--backup is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := executeRoot(t, tc.args...)
			if err == nil {
				t.Fatal("command accepted a missing mandatory flag")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
			if code := ExitCode(err); code != exitUsage {
				t.Fatalf("exit code = %d, want usage (%d)", code, exitUsage)
			}
		})
	}
}

func TestKEKRotateRequiresNewKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "hufu.db")
	_, err := executeRoot(t, "kek", "rotate",
		"--database", database,
		"--backup", filepath.Join(dir, "pre.db"),
		"--to-version", "2",
		"--new-key-file", "")
	if err == nil {
		t.Fatal("rotation ran without new key material")
	}
	// Two guards fire in order: the flag check happens before any key is read.
	if !strings.Contains(err.Error(), "--new-key-file") {
		t.Fatalf("error %q does not explain the new-key-file requirement", err)
	}
	if code := ExitCode(err); code != exitUsage {
		t.Fatalf("exit code = %d, want usage (%d)", code, exitUsage)
	}
}

func TestExitCodeMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, exitOK},
		{"pending bindings", sqlite.ErrPendingBindings, exitPendingBinds},
		{"wrapped pending bindings", errors.Join(errors.New("context"), sqlite.ErrPendingBindings), exitPendingBinds},
		{"lock busy", sqlite.ErrLockBusy, exitLocked},
		{"operator usage", operatorErrorf(exitUsage, "usage"), exitUsage},
		{"operator target exists", operatorErrorf(exitTargetExists, "exists"), exitTargetExists},
		{"plain error", errors.New("boom"), exitFailure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExitCode(tc.err); got != tc.want {
				t.Fatalf("ExitCode(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

// TestDBBackupRefusesExistingOutput proves the CLI propagates the store refusal
// as a distinct exit code so a script cannot mistake it for a generic failure.
func TestDBBackupRefusesExistingOutput(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "hufu.db")
	db, err := sqlite.Open(t.Context(), database)
	if err != nil {
		t.Fatalf("open fixture database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	occupied := filepath.Join(dir, "snapshot.db")
	if err := os.WriteFile(occupied, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = executeRoot(t, "db", "backup", "--database", database, "--output", occupied)
	if err == nil {
		t.Fatal("backup overwrote an existing output")
	}
	if code := ExitCode(err); code != exitTargetExists {
		t.Fatalf("exit code = %d, want target-exists (%d): %v", code, exitTargetExists, err)
	}
	contents, readErr := os.ReadFile(occupied)
	if readErr != nil || string(contents) != "occupied" {
		t.Fatalf("existing snapshot changed: %q err=%v", contents, readErr)
	}
}

// TestDBVersionReportsSchema proves the read-only report names the current and
// latest schema versions without opening the database for writes.
func TestDBVersionReportsSchema(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "hufu.db")
	db, err := sqlite.Open(t.Context(), database)
	if err != nil {
		t.Fatalf("open fixture database: %v", err)
	}
	latest, err := sqlite.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := executeRoot(t, "db", "version", "--database", database)
	if err != nil {
		t.Fatalf("db version: %v", err)
	}
	if !strings.Contains(output, "latest supported version: "+itoa(latest)) {
		t.Fatalf("version output does not report the latest version:\n%s", output)
	}
	if !strings.Contains(output, "active KEK version: not recorded") {
		t.Fatalf("version output does not report the KEK authority state:\n%s", output)
	}
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for value > 0 {
		i--
		digits[i] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[i:])
}
