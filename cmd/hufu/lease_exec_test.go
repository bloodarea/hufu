// Lease exec tests verify post-task revocation and environment injection for dynamic credentials.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestLeaseExecTestChild(t *testing.T) {
	if os.Getenv("HUFU_EXEC_TEST_CHILD") != "yes" {
		return
	}
	for _, arg := range os.Args {
		switch arg {
		case "hufu-success":
			if os.Getenv("PGUSER") != "fixture-user" || os.Getenv("PGPASSWORD") != "fixture-password" || os.Getenv("AWS_SECRET_ACCESS_KEY") != "" || os.Getenv("HUFU_IDENTITY_PASSPHRASE") != "" {
				os.Exit(98)
			}
			os.Exit(0)
		case "hufu-exit":
			os.Exit(37)
		case "hufu-wait":
			if os.WriteFile(filepath.Join(os.Getenv("HUFU_EXEC_TEST_DIR"), "ready"), nil, 0600) != nil {
				os.Exit(97)
			}
			time.Sleep(10 * time.Second)
			os.Exit(96)
		}
	}
	os.Exit(99)
}

func TestLeaseExecRevokesAfterTask(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode             string
		code                   int
		revokeFails, failStart bool
	}{
		{"success", "hufu-success", 0, false, false},
		{"failure", "hufu-exit", 37, false, false},
		{"cleanup also fails", "hufu-exit", 37, true, false},
		{"cleanup fails after success", "hufu-success", 1, true, false},
		{"cancel", "hufu-wait", 130, false, false},
		{"failed start", "hufu-success", 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGPASSWORD", "stale-fixture-password")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "stale-fixture-aws")
			t.Setenv("HUFU_IDENTITY_PASSPHRASE", "stale-fixture-identity")
			t.Setenv("HUFU_EXEC_TEST_CHILD", "yes")
			dir := t.TempDir()
			t.Setenv("HUFU_EXEC_TEST_DIR", dir)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var output bytes.Buffer
			command := &cobra.Command{}
			command.SetOut(&output)
			command.SetErr(&output)
			sequence := []string{}
			path := self
			if tc.failStart {
				path = filepath.Join(dir, "faulty-executable.exe")
				if err := os.WriteFile(path, []byte("not an executable"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			called := func(rctx context.Context, method string, payload map[string]any) (json.RawMessage, error) {
				sequence = append(sequence, method)
				if rctx.Err() != nil {
					t.Fatal("cleanup inherited canceled task context")
				}
				if payload["provider_id"] != "fixture" {
					t.Fatal("wrong provider")
				}
				if method == leaseIssueMethod {
					if payload["task_bound"] != true {
						t.Fatal("issue did not request task-bound authorization")
					}
					return json.Marshal(leaseCredential{CredentialID: "opaque-id", Engine: "database", Username: "fixture-user", Password: "fixture-password", Revocable: true, ExpiresAt: time.Now().Add(time.Minute).Unix()})
				}
				if payload["credential_id"] != "opaque-id" {
					t.Fatal("wrong credential ID")
				}
				if tc.revokeFails {
					return nil, errors.New("untrusted fixture-password")
				}
				return json.RawMessage(`{}`), nil
			}
			if tc.mode == "hufu-wait" {
				go func() {
					for ctx.Err() == nil {
						if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
							cancel()
							return
						}
						time.Sleep(5 * time.Millisecond)
					}
				}()
			}
			result := taskLeaseExec(ctx, command, "fixture", []string{path, "-test.run=^TestLeaseExecTestChild$", "--", tc.mode}, called)
			code := 0
			var child *childExitError
			if errors.As(result, &child) {
				code = child.code
			} else if result != nil {
				code = 1
			}
			if code != tc.code || strings.Join(sequence, ",") != "IssueLease,RevokeLease" {
				t.Fatalf("exit=%d operations=%v error=%v", code, sequence, result)
			}
			if os.Getenv("PGPASSWORD") != "stale-fixture-password" {
				t.Fatal("parent environment mutated")
			}
			if strings.Contains(output.String(), "fixture-password") || (result != nil && strings.Contains(result.Error(), "fixture-password")) {
				t.Fatal("lease output leaked contents")
			}
		})
	}
}

func TestLeaseExecAWSSSHAndGenericEnvironment(t *testing.T) {
	const parentAccess = "aws_access_key_id=stale"
	for _, item := range []struct {
		lease leaseCredential
		want  string
	}{
		{leaseCredential{Engine: "aws", Token: `{"access_key":"example","secret_key":"placeholder","security_token":"temporary"}`}, "AWS_SESSION_TOKEN=temporary"},
		{leaseCredential{Engine: "ssh", Token: "fixture-otp"}, "HUFU_SSH_OTP=fixture-otp"},
		{leaseCredential{Engine: "generic", Token: "fixture-generic"}, "HUFU_LEASE_TOKEN=fixture-generic"},
	} {
		env, err := leaseChildEnv([]string{"DB_HOST=loopback", "PGPASSWORD=stale", parentAccess, "HUFU_SSH_OTP=stale"}, item.lease)
		output := strings.Join(env, ",")
		if err != nil || !strings.Contains(output, item.want) || !strings.Contains(output, "DB_HOST=loopback") || strings.Contains(output, "stale") {
			t.Fatal("unexpected child environment")
		}
	}
	if _, err := leaseChildEnv(nil, leaseCredential{Engine: "aws", Token: `{"access_key":"example","secret_key":"placeholder"}`}); err == nil {
		t.Fatal("AWS long-lived key pair permitted")
	}
}
