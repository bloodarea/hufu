// Executable smoke receipts are opt-in because bind may create the real OS
// keyring identity; regular tests exclusively use isolated in-memory storage.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestExecutableCLIReceipts(t *testing.T) {
	if os.Getenv("HUFU_RUN_CLI_SMOKE") != "1" {
		t.Skip("set HUFU_RUN_CLI_SMOKE=1 for real executable/keyring receipts")
	}
	directory := t.TempDir()
	binary := filepath.Join(directory, "hufu")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed (%d diagnostic bytes)", len(output))
	}
	var fixtureIdentity []string
	if os.Getenv("HUFU_CLI_E2E_HEADLESS") == "1" {
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			t.Fatal("create temporary passphrase")
		}
		passPath := filepath.Join(directory, "identity.pass")
		if err := os.WriteFile(passPath, []byte(hex.EncodeToString(secret[:])), 0o600); err != nil {
			t.Fatal("write temporary passphrase file")
		}
		fixtureIdentity = []string{"--identity-file", filepath.Join(directory, "client.identity"), "--identity-passphrase-file", passPath}
	}
	run := func(input string, args ...string) (string, error) {
		command := exec.Command(binary, args...)
		command.Stdin = strings.NewReader(input)
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(entry), "HUFU_") {
				command.Env = append(command.Env, entry)
			}
		}
		var output bytes.Buffer
		command.Stdout = &output
		command.Stderr = &output
		err := command.Run()
		return output.String(), err
	}
	for _, args := range [][]string{{"--help"}, {"trust", "--help"}, {"trust", "add", "--help"}, {"bind", "--help"}, {"connect", "--help"}, {"serve", "--help"}, {"lease", "--help"}, {"exec", "--help"}, {"status", "--help"}, {"git-helper", "--help"}} {
		out, err := run("", args...)
		if err != nil || !strings.Contains(out, "Usage:") {
			t.Fatal("executable help failed")
		}
		t.Logf("%s: exit=0", strings.Join(args, " "))
	}
	server := "127.0.0.1:1"
	dataDir := filepath.Join(directory, "config")
	for _, pin := range []string{"sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)} {
		out, err := run("", "--data-dir", dataDir, "trust", "add", "--server", server, "--pin", pin)
		if err != nil {
			t.Fatal("real trust add failed")
		}
		t.Logf("trust add --server %s --pin <public SPKI>: exit=0; %s", server, strings.TrimSpace(out))
	}
	out, err := run("", "--data-dir", dataDir, "status", "--server", server, "--json")
	if err != nil || !json.Valid([]byte(out)) {
		t.Fatal("real status JSON failed")
	}
	t.Logf("status --json: exit=0; %s", strings.TrimSpace(out))
	out, err = run("", append(fixtureIdentity, "--data-dir", dataDir, "--server", server, "--timeout", "2s", "bind")...)
	if err == nil || !strings.Contains(out, "cannot connect to pinned Hufu server") {
		t.Fatalf("real bind did not produce expected connection failure (%d diagnostic bytes)", len(out))
	}
	t.Logf("bind (no server): exit=1; %s", strings.TrimSpace(out))
	input := "protocol=https\nhost=github.com\npath=owner/repo.git\n\n"
	out, err = run(input, append(fixtureIdentity, "--data-dir", dataDir, "--server", server, "--timeout", "2s", "git-helper", "get")...)
	if err == nil || strings.Contains(out, "password=") || !strings.Contains(out, "short token request denied") {
		t.Fatal("real helper get failed unsafely")
	}
	t.Logf("git-helper get (stdin protocol/host/path; no server): exit=1; %s", strings.TrimSpace(out))
	for _, action := range []string{"store", "erase"} {
		out, err = run(input, "git-helper", action)
		if err != nil || out != "" {
			t.Fatal("real helper no-op failed")
		}
		t.Logf("git-helper %s: exit=0; stdout empty", action)
	}
}
