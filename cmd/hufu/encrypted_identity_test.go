// The CLI fallback is opt-in, immutable on unlock failure, and independent of
// OS secure-store availability. These tests use disposable credentials only.
package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/identity"
)

func TestExplicitClientEncryptedIdentity(t *testing.T) {
	dir := t.TempDir()
	cfg := &clientConfig{
		identityFile:   filepath.Join(dir, "client.identity"),
		passphraseFile: filepath.Join(dir, "passphrase"),
		deps:           clientDependencies{store: &memoryStore{unavailable: true}},
	}
	putPassphrase := func(s string) {
		t.Helper()
		if err := os.Remove(cfg.passphraseFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		f, err := identity.CreateOwnerOnlyFile(cfg.passphraseFile)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(s)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (&clientConfig{identityFile: cfg.identityFile}).loadDevice(true); err == nil {
		t.Fatal("identity selection accepted without both flags")
	}
	const passphrase = "synthetic-headless-fixture"
	putPassphrase(passphrase + "\r\n")
	if _, err := cfg.loadDevice(false); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("no-create probe = %v", err)
	}
	if _, err := os.Stat(cfg.identityFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("probe created an identity: %v", err)
	}
	first, err := cfg.loadDevice(true)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.identityFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(before, []byte("HUFUKEY\x01")) || bytes.Contains(before, []byte(passphrase)) {
		t.Fatal("identity file does not have the expected encrypted-only format")
	}
	putPassphrase(passphrase + "\n")
	again, err := cfg.loadDevice(true)
	if err != nil {
		t.Fatal(err)
	}
	firstFP, firstErr := first.Fingerprint()
	againFP, againErr := again.Fingerprint()
	if firstErr != nil || againErr != nil || firstFP != againFP {
		t.Fatal("different identity after unlock")
	}
	out, _, err := executeCLI(cfg.deps, "", "--data-dir", dir, "--identity-file", cfg.identityFile, "--identity-passphrase-file", cfg.passphraseFile, "status", "--json")
	if err != nil || !strings.Contains(out, "\"identity\": \"present\"") || !strings.Contains(out, "explicit opt-in") || strings.Contains(out, passphrase) {
		t.Fatalf("status did not report the explicit backend safely: %v", err)
	}
	putPassphrase("synthetic-incorrect-passphrase")
	if _, err = cfg.loadDevice(true); !errors.Is(err, identity.ErrDecryptionFailed) {
		t.Fatalf("wrong passphrase = %v", err)
	}
	after, err := os.ReadFile(cfg.identityFile)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("wrong passphrase changed the identity file")
	}
}
