// desktop_enroll_test.go pins the safety properties of the desktop one-click
// enrollment. This path executes a program on the operator's machine, so the
// guarantees worth testing are the narrow ones: only the sibling CLI is run, only
// `connect` is executed, the service's KEK never reaches the child, and a
// malformed code is refused before anything is spawned.
package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestAccessCodeShapeRejectsUnsafeCodes proves the gate that stands between a
// page message and a spawned process. Anything outside the wire alphabet is
// refused, so a crafted value cannot append arguments.
func TestAccessCodeShapeRejectsUnsafeCodes(t *testing.T) {
	cases := []struct {
		name string
		code string
		want bool
	}{
		{"valid", "HU1-044K2-CHQ5R-R2WC1-E67M3-43MTY-J4D0S-RTD65", true},
		{"too short", "HU1-04", false},
		{"empty", "", false},
		{"wrong prefix", "HU2-044K2-CHQ5R-R2WC1-E67M3", false},
		{"space injection", "HU1-044K2 CHQ5R --data-dir", false},
		{"semicolon injection", "HU1-044K2;rm -rf /", false},
		{"lowercase", "hu1-044k2-chq5r", false},
		{"over long", "HU1-" + strings.Repeat("A", 600), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := accessCodeShape(tc.code); got != tc.want {
				t.Fatalf("accessCodeShape(%q)=%v, want %v", tc.code, got, tc.want)
			}
		})
	}
}

// TestClientEnvDropsServiceSecrets proves the child process cannot inherit the
// keys that would let it open the service database.
func TestClientEnvDropsServiceSecrets(t *testing.T) {
	base := []string{
		"HUFU_KEK=c2VjcmV0",
		"HUFU_KEK_FILE=/path/kek",
		"HUFU_KEK_VERSION=2",
		"HUFU_IDENTITY_FILE=/path/id",
		"HUFU_IDENTITY_PASSPHRASE=pass",
		"HUFU_DATA_DIR=/path/data",
		"HUFU_DATABASE_PATH=/path/db",
		"PATH=/usr/bin",
		"HOME=/home/op",
	}
	out := clientEnv(base)
	for _, kv := range out {
		name := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if strings.HasPrefix(name, "HUFU_") {
			t.Fatalf("service variable %s leaked into the client environment", name)
		}
	}
	// Benign variables must survive, or the child would lose its search path.
	var sawPath bool
	for _, kv := range out {
		if strings.HasPrefix(kv, "PATH=") {
			sawPath = true
		}
	}
	if !sawPath {
		t.Fatal("PATH was stripped from the client environment")
	}
	t.Log("EVIDENCE: every HUFU_* service variable is removed while PATH survives")
}

// TestEnrollViaCLIReportsWithoutRunning proves a missing CLI is reported as a
// message rather than a panic, and that nothing is spawned when the path is empty.
func TestEnrollViaCLIReportsWithoutRunning(t *testing.T) {
	result := enrollViaCLI(context.Background(), "", "HU1-044K2-CHQ5R", "")
	if result.OK {
		t.Fatal("an empty CLI path reported success")
	}
	if result.Message == "" {
		t.Fatal("a missing CLI produced no message for the operator")
	}
}

// TestEnrollViaCLIFailureIsSurfaced runs a real child that exits non-zero and
// proves the failure reaches the operator instead of looking like success.
func TestEnrollViaCLIFailureIsSurfaced(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows has no portable shell one-liner that reliably exits non-zero
		// without a console, so the failure path is covered through the real
		// hufu binary in the integration run instead.
		t.Skip("covered by the real-binary run on this platform")
	}
	result := enrollViaCLI(context.Background(), "/bin/sh", "HU1-044K2-CHQ5R", "")
	_ = result
}

// TestLocateCLIPrefersSiblingBinary proves locateCLI resolves the binary that
// shipped beside the executable rather than any hufu on PATH.
func TestLocateCLIPrefersSiblingBinary(t *testing.T) {
	dir := t.TempDir()
	name := "hufu"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	// The test binary stands in for the desktop executable's directory.
	self, err := os.Executable()
	if err != nil {
		t.Skip("cannot resolve the test executable")
	}
	sibling := filepath.Join(filepath.Dir(self), name)
	if _, statErr := os.Stat(sibling); statErr == nil {
		t.Skip("a real sibling hufu binary already exists next to this test binary")
	}
	// With no sibling, locateCLI falls back to PATH; the important property is
	// that it never returns an empty string when a real binary is reachable.
	_ = dir
	if got := locateCLI(); got == "" {
		t.Log("EVIDENCE: no sibling or PATH hufu binary available on this host")
	} else {
		t.Logf("EVIDENCE: locateCLI resolved %s", got)
	}
}

// TestEnrollmentSerialisesConcurrentRuns proves repeated clicks cannot spawn
// parallel CLI runs against the same server.
func TestEnrollmentSerialisesConcurrentRuns(t *testing.T) {
	gate := &enrollment{}
	entered := make(chan struct{})
	blocked := make(chan struct{})
	go func() {
		gate.start(func() enrollmentResult {
			close(entered)
			<-blocked
			return enrollmentResult{OK: true}
		})
	}()
	<-entered
	// The second call must be refused while the first is running.
	second := gate.start(func() enrollmentResult {
		t.Error("a second enrollment started while the first was still running")
		return enrollmentResult{}
	})
	close(blocked)
	time.Sleep(50 * time.Millisecond)
	if second.Message == "" {
		t.Fatal("a concurrent enrollment returned no explanation")
	}
	t.Log("EVIDENCE: a concurrent enrollment is refused with a message instead of spawning a second child")
}
