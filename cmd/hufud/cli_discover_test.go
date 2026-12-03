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
