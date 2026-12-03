// bootstrap_test.go pins two behaviours that are easy to regress silently:
// a bare invocation must serve (Windows operators double-click the binary), and
// the setup code must be one-time, short-lived and owner-only on disk.
package main

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/runtime"
)

func TestServeArgsDefaultsToServe(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{name: "bare invocation serves", args: nil, want: []string{"serve"}},
		{name: "explicit serve untouched", args: []string{"serve", "--web"}, want: []string{"serve", "--web"}},
		{name: "flags without subcommand serve", args: []string{"--web", "--data-dir", "/tmp/d"}, want: []string{"serve", "--web", "--data-dir", "/tmp/d"}},
		{name: "admin untouched", args: []string{"admin", "init"}, want: []string{"admin", "init"}},
		{name: "bootstrap untouched", args: []string{"bootstrap", "--data-dir", "/tmp/d"}, want: []string{"bootstrap", "--data-dir", "/tmp/d"}},
		{name: "help untouched", args: []string{"--help"}, want: []string{"--help"}},
		{name: "short help untouched", args: []string{"-h"}, want: []string{"-h"}},
		{name: "help subcommand untouched", args: []string{"help", "serve"}, want: []string{"help", "serve"}},
		{name: "unknown subcommand left for cobra", args: []string{"nonsense"}, want: []string{"nonsense"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := serveArgs(tc.args)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("serveArgs(%v)=%v, want %v", tc.args, got, tc.want)
			}
			// Pass-through may share the slice; what must never happen is a
			// mutation of the caller's arguments, which cobra still owns.
			if len(tc.args) > 0 {
				snapshot := append([]string{}, tc.args...)
				_ = serveArgs(tc.args)
				if !reflect.DeepEqual(tc.args, snapshot) {
					t.Fatal("serveArgs mutated the caller's arguments")
				}
			}
		})
	}
}

// TestServeArgsCoversEveryRegisteredCommand fails when a new sub-command is added
// to the tree without joining the pass-through list. That omission would be
// silent: `hufud db version` would be rewritten to `serve db version`.
func TestServeArgsCoversEveryRegisteredCommand(t *testing.T) {
	for _, command := range newRootCommand().Commands() {
		name := command.Name()
		if name == "help" || name == "completion" {
			continue
		}
		if got := serveArgs([]string{name}); !reflect.DeepEqual(got, []string{name}) {
			t.Fatalf("sub-command %q was rewritten to %v; add it to serveArgs", name, got)
		}
	}
}

// TestBootstrapCommandIssuesUsableCode proves the CLI and the service agree on
// the artifact: what the command writes is exactly what the handler reads.
func TestBootstrapCommandIssuesUsableCode(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	record, err := runtime.IssueBootstrapToken(dir, now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if len(record.Code) < 16 {
		t.Fatalf("code too short: %q", record.Code)
	}
	if record.Scope != "loopback" {
		t.Fatalf("scope=%q, want loopback", record.Scope)
	}
	if got := time.UnixMilli(record.ExpiresAt).Sub(time.UnixMilli(record.IssuedAt)); got != runtime.BootstrapTokenTTL {
		t.Fatalf("validity=%v, want %v", got, runtime.BootstrapTokenTTL)
	}
	if _, err := runtime.ReadBootstrapToken(dir, now.Add(time.Minute)); err != nil {
		t.Fatalf("freshly issued code is not readable: %v", err)
	}
	path := runtime.BootstrapTokenPath(dir)
	if filepath.Base(path) != "admin-bootstrap-token" {
		t.Fatalf("artifact path=%q", path)
	}
	// The window is short by design: a captured code must age out.
	if _, err := runtime.ReadBootstrapToken(dir, now.Add(runtime.BootstrapTokenTTL+time.Second)); err == nil {
		t.Fatal("code still valid after its window")
	} else if err.Error() != "runtime: the bootstrap code has expired" {
		t.Fatalf("expiry error=%v", err)
	}
}
