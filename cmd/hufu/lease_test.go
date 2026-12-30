// The lease subcommand is the operator-facing entry to a dynamic engine. Its
// argument validation must run before any connection is attempted, and the
// credential must land in a file the operator named rather than on a stream.
package main

import (
	"encoding/json"
	"github.com/bloodarea/hufu/internal/privatefile"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLeaseRequiresProviderAndOut(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"lease", "issue"}, "lease issue requires --provider"},
		{[]string{"lease", "issue", "--provider", "vault"}, "lease issue requires --out"},
		{[]string{"lease", "revoke", "--provider", "vault"}, "lease revoke requires --credential"},
		{[]string{"lease", "revoke", "--credential", "cred-1"}, "lease revoke requires --provider"},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, "_"), func(t *testing.T) {
			_, stderr, err := executeCLI(defaultDependencies(), "", tc.args...)
			if err == nil {
				t.Fatalf("%v succeeded without required flags", tc.args)
			}
			combined := err.Error() + stderr
			if !strings.Contains(combined, tc.want) {
				t.Fatalf("%v error = %q, want %q", tc.args, combined, tc.want)
			}
		})
	}
}

func TestLeaseUnknownSubcommand(t *testing.T) {
	if _, _, err := executeCLI(defaultDependencies(), "", "lease", "extend"); err == nil {
		t.Fatal("lease accepted an unknown subcommand")
	}
}

func TestWriteLeaseCredentialCreates0600AndRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credential.json")
	credential := leaseCredential{
		CredentialID: "cred-1", Engine: "database", Username: "leased-user",
		Password: "leased-pass", ExpiresAt: 1700000000, Revocable: true,
	}
	if err := writeLeaseCredential(path, credential, true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows ignores POSIX mode bits and reports 0666 regardless, so the check
	// there is the verified DACL, not info.Mode(). Both platforms must reach the
	// same guarantee: only the creating user can read the credential.
	if runtime.GOOS == "windows" {
		if err := privatefile.Verify(path); err != nil {
			t.Fatalf("credential file is not creator-only: %v", err)
		}
	} else if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %o, want 600", perm)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got leaseReceipt
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("receipt is not valid JSON: %v", err)
	}
	if got.Username != "leased-user" || got.Password != "leased-pass" {
		t.Fatalf("receipt = %+v, want the issued credential", got)
	}
	if got.Engine != "database" || got.CredentialID != "cred-1" {
		t.Fatalf("receipt lost its identifying fields: %+v", got)
	}
	// A second issue to the same path must fail rather than replace a credential
	// another process may already be using.
	if err := writeLeaseCredential(path, credential, true); err == nil {
		t.Fatal("an existing credential file was overwritten")
	}
}

func TestLeaseReceiptWarnsWhenNotRevocable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credential.json")
	if err := writeLeaseCredential(path, leaseCredential{Engine: "ssh", Token: "ssh-key", ExpiresAt: 1700000000, Revocable: false}, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The operator must be told the credential cannot be recalled; hiding that
	// would misrepresent the exposure.
	if !strings.Contains(string(raw), "cannot be recalled") {
		t.Fatalf("an unrevocable credential carried no warning:\n%s", raw)
	}
}

func TestLeaseReceiptOmitsUnsetFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credential.json")
	if err := writeLeaseCredential(path, leaseCredential{Engine: "database", Username: "u", Password: "p", ExpiresAt: 1700000000, Revocable: true}, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A database credential must not carry an empty token field, which would
	// suggest the engine issued one.
	if strings.Contains(string(raw), `"token"`) {
		t.Fatalf("a database receipt included an empty token field:\n%s", raw)
	}
	if strings.Contains(string(raw), `"note"`) {
		t.Fatalf("a revocable receipt carried the unrevocable note:\n%s", raw)
	}
}
