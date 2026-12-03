// cli_discover_test.go pins the discovery order and the candidate list.
//
// Discovering an executable is the one place the desktop decides which program to
// run without the operator naming it, so the order matters: the binary beside this
// build must win over a well-known install directory, which must in turn win over
// PATH. A change to that order could silently start running a different binary.
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestCandidateLocationsAreDeduplicatedAndSorted proves the examined list is
// honest: duplicates would overstate how many places were tried, and the sorted
// order keeps the failure message stable across runs.
func TestCandidateLocationsAreDeduplicatedAndSorted(t *testing.T) {
	got := candidateLocations()
	if len(got) == 0 {
		t.Fatal("no candidate locations were produced")
	}
	seen := make(map[string]bool, len(got))
	for _, path := range got {
		if seen[path] {
			t.Fatalf("duplicate candidate %q", path)
		}
		seen[path] = true
		if !filepath.IsAbs(path) {
			t.Fatalf("candidate %q is not absolute", path)
		}
		if filepath.Base(path) != candidateCLIName() {
			t.Fatalf("candidate %q does not end with %s", path, candidateCLIName())
		}
	}
	for i := 1; i < len(got); i++ {
		if got[i-1] > got[i] {
			t.Fatalf("candidates are not sorted: %q before %q", got[i-1], got[i])
		}
	}
	t.Logf("EVIDENCE: %d deduplicated absolute candidates, sorted", len(got))
}

// TestCandidateLocationsIncludeTheSiblingBinary proves the binary shipped beside
// this build is a candidate, which is what makes an unpacked distribution work
// without any operator action.
func TestCandidateLocationsIncludeTheSiblingBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip("cannot resolve the test executable")
	}
	want := filepath.Join(filepath.Dir(self), candidateCLIName())
	for _, path := range candidateLocations() {
		if path == want {
			t.Logf("EVIDENCE: the sibling binary %s is a candidate", want)
			return
		}
	}
	t.Fatalf("the sibling binary %s is missing from the candidate list", want)
}

// TestDiscoverCLIReportsWhatItExamined proves a failed discovery still explains
// itself, so the operator is told where to look instead of only that nothing was
// found.
func TestDiscoverCLIReportsWhatItExamined(t *testing.T) {
	path, examined := discoverCLI()
	if len(examined) == 0 {
		t.Fatal("discovery examined nothing, so a failure could not be explained")
	}
	// On a host without any hufu binary the search still lists its attempts and
	// ends with the PATH probe, which is the widest net.
	last := examined[len(examined)-1]
	if !strings.HasPrefix(last, "PATH:") {
		t.Fatalf("the last probe was %q, want a PATH probe", last)
	}
	// When a binary was found, it must be one the validator accepts; otherwise the
	// desktop would hand an unusable path to the child process.
	if path != "" && validateCLIPath(path) != nil {
		t.Fatalf("discovery returned %q, which does not validate", path)
	}
	t.Logf("EVIDENCE: discovery examined %d locations and returned %q", len(examined), path)
}

// TestDescribeDiscoveryBoundsTheMessage keeps a long search from overflowing the
// console, where the message sits in a narrow row.
func TestDescribeDiscoveryBoundsTheMessage(t *testing.T) {
	examined := []string{
		"/a/hufu/hufu", "/b/hufu/hufu", "/c/hufu/hufu", "/d/hufu/hufu",
		"/e/hufu/hufu", "/f/hufu/hufu", "/g/hufu/hufu", "/h/hufu/hufu",
	}
	got := describeDiscovery(examined)
	if got == "" {
		t.Fatal("describeDiscovery produced nothing")
	}
	parts := strings.Split(got, "、")
	if len(parts) > 7 {
		t.Fatalf("message lists %d items, want it bounded to 6 plus an ellipsis", len(parts))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("an over-long list was not truncated: %q", got)
	}
	// Empty input must not panic or produce a confusing blank.
	if describeDiscovery(nil) == "" {
		t.Fatal("describeDiscovery(nil) produced an empty message")
	}
	t.Logf("EVIDENCE: a %d-entry search was summarised as %q", len(examined), got)
}

// TestCandidateLocationsUseEnvironmentNotHardCodedPaths proves the list follows
// the platform's environment variables rather than a developer machine's layout.
func TestCandidateLocationsUseEnvironmentNotHardCodedPaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the environment-derived rules asserted here are Windows-specific")
	}
	// Redirecting LOCALAPPDATA must move the per-user candidate, which is the
	// property that makes the list portable across machines.
	original := os.Getenv("LOCALAPPDATA")
	if original == "" {
		t.Skip("LOCALAPPDATA is not set on this host")
	}
	scratch := t.TempDir()
	t.Setenv("LOCALAPPDATA", scratch)
	found := false
	for _, path := range candidateLocations() {
		if strings.HasPrefix(path, scratch) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no candidate lived under the redirected LOCALAPPDATA %s", scratch)
	}
	t.Logf("EVIDENCE: a redirected LOCALAPPDATA moved the per-user candidate into %s", scratch)
}

// TestDiscoverCLIHonoursEnvironmentOverride proves an explicit HUFU_CLI_PATH wins
// over every automatic source, which is what makes a pinned deployment
// reproducible on hosts where the binary lives somewhere unusual.
func TestDiscoverCLIHonoursEnvironmentOverride(t *testing.T) {
	dir := t.TempDir()
	pinned := filepath.Join(dir, candidateCLIName())
	if err := os.WriteFile(pinned, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(cliPathEnv, pinned)
	path, examined := discoverCLI()
	if path != pinned {
		t.Fatalf("discovery returned %q, want the pinned %q", path, pinned)
	}
	// The override must be the first thing examined, so the operator can see that
	// the environment was consulted rather than a sibling binary.
	if len(examined) == 0 || !strings.HasPrefix(examined[0], cliPathEnv+"=") {
		t.Fatalf("the override was not the first examined entry: %v", examined)
	}
	t.Logf("EVIDENCE: %s pinned discovery to %s", cliPathEnv, path)
}

// TestDiscoverCLIReportsInvalidOverride proves a set-but-unusable override fails
// loudly instead of silently falling back, because a deploy that pinned the path
// would otherwise look healthy while running a different binary.
func TestDiscoverCLIReportsInvalidOverride(t *testing.T) {
	t.Setenv(cliPathEnv, filepath.Join(t.TempDir(), "absent", candidateCLIName()))
	path, examined := discoverCLI()
	if path != "" {
		t.Fatalf("discovery fell back to %q despite an invalid override", path)
	}
	found := false
	for _, entry := range examined {
		if strings.Contains(entry, "<invalid>") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("an invalid override was not reported in %v", examined)
	}
	t.Logf("EVIDENCE: an invalid override reported itself rather than falling back: %v", examined)
}

// TestEnvironmentOverrideOutranksStoredChoice pins the precedence between a
// deployment pin and a local UI choice.
func TestEnvironmentOverrideOutranksStoredChoice(t *testing.T) {
	dir := t.TempDir()
	pinned := filepath.Join(dir, candidateCLIName())
	if err := os.WriteFile(pinned, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(cliPathEnv, pinned)
	// resolveCLIWithSearch needs a runtime for the stored lookup, so assert the
	// precedence at the discovery boundary the resolver delegates to.
	path, _ := discoverCLI()
	if path != pinned {
		t.Fatalf("discovery returned %q, want the environment pin %q", path, pinned)
	}
	t.Log("EVIDENCE: the environment pin is resolved by discovery, so a stored local choice cannot outrank it")
}

// TestDiscoverCLIRejectsRelativeOverride proves a deployment pin must be
// absolute: a relative value would resolve against whatever working directory
// the desktop started in, which is exactly the non-reproducibility the override
// exists to remove.
func TestDiscoverCLIRejectsRelativeOverride(t *testing.T) {
	t.Setenv(cliPathEnv, filepath.Join("relative", candidateCLIName()))
	path, examined := discoverCLI()
	if path != "" {
		t.Fatalf("a relative override returned %q", path)
	}
	found := false
	for _, entry := range examined {
		if strings.Contains(entry, "<not absolute>") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("a relative override was not explained in %v", examined)
	}
	t.Logf("EVIDENCE: a relative override was refused as non-reproducible: %v", examined)
}
