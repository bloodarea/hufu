// The installed npm probe verifies platform launch behavior without contacting
// a registry; network forwarding itself is exercised by the C4 lifecycle tests.
package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestInstalledNPMLaunch(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm executable unavailable")
	}
	deps, device := testDependencies(t)
	dir := t.TempDir()
	server, pin := testPeer(t, device, nil, nil)
	enrollTrust(t, deps, dir, server, pin)
	out, _, err := executeCLI(deps, "", "--data-dir", dir, "--server", server, "exec", "--provider", "managed", "--scope", "@org", "--", npm, "--version")
	if err != nil || strings.TrimSpace(out) == "" {
		t.Fatal("installed npm did not start through scoped exec")
	}
	t.Logf("installed npm --version: exit=0; %s", strings.TrimSpace(out))
}
