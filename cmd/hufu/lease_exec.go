// Temporary lease material goes only to the selected child process. No shell,
// environment settings on the parent, files, or credential-bearing arguments.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

type leaseControl func(context.Context, string, map[string]any) (json.RawMessage, error)

func newLeaseExecCommand(cfg *clientConfig) *cobra.Command {
	var provider string
	command := &cobra.Command{
		Use:   "exec --provider <id> -- command [args...]",
		Short: "Run one command with temporary credentials, then revoke the lease",
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 0 || len(args) == 0 {
				return errors.New("lease exec requires -- followed by an executable and its arguments")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if !validProviderID(provider) {
				return errors.New("lease exec requires a valid --provider")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			call := func(ctx context.Context, method string, payload map[string]any) (json.RawMessage, error) {
				return leaseCallContext(ctx, cfg, method, payload)
			}
			return taskLeaseExec(ctx, cmd, provider, args, call)
		},
	}
	command.Flags().StringVar(&provider, "provider", "", "vaultdyn provider identifier")
	return command
}

func taskLeaseExec(ctx context.Context, cmd *cobra.Command, provider string, args []string, call leaseControl) (result error) {
	// Resolve the executable first, so a nonexistent command never acquires a lease.
	path, err := exec.LookPath(args[0])
	if err != nil {
		return errors.New("cannot find lease command executable")
	}
	raw, err := call(ctx, leaseIssueMethod, map[string]any{"provider_id": provider, "task_bound": true})
	if err != nil {
		if ctx.Err() != nil {
			return &childExitError{code: 130}
		}
		return err
	}
	var c leaseCredential
	decodeErr := json.Unmarshal(raw, &c)
	clear(raw)
	if decodeErr != nil || c.CredentialID == "" {
		return errors.New("server returned an unusable lease receipt; task was not started")
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
		defer cancel()
		if receipt, err := call(clean, leaseRevokeMethod, map[string]any{"provider_id": provider, "credential_id": c.CredentialID}); err != nil {
			// Do not print a response, command line, credential ID, or underlying
			// error. A revocation received by the daemon is persisted for retry.
			failure := errors.New("could not confirm lease revocation; check active credentials in the admin console")
			if result == nil {
				result = failure
			} else {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "hufu:", failure)
			}
		} else {
			clear(receipt)
		}
	}()
	if !c.Revocable || c.ExpiresAt <= time.Now().Unix() {
		return errors.New("server returned an expired or non-revocable lease; task was not started")
	}
	env, err := leaseChildEnv(os.Environ(), c)
	if err != nil {
		return err
	}
	childCtx, cancelChild := context.WithDeadline(ctx, time.Unix(c.ExpiresAt, 0))
	defer cancelChild()
	child := exec.CommandContext(childCtx, path, args[1:]...)
	child.Env = env
	child.Stdin = cmd.InOrStdin()
	child.Stdout = cmd.OutOrStdout()
	child.Stderr = cmd.ErrOrStderr()
	child.WaitDelay = 2 * time.Second
	err = child.Run()
	clear(env)
	if ctx.Err() != nil {
		return &childExitError{code: 130}
	}
	if childCtx.Err() != nil {
		return &childExitError{code: 124}
	}
	if err == nil {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code := exit.ExitCode()
		if code < 1 {
			code = 1
		}
		return &childExitError{code: code}
	}
	return errors.New("cannot start or wait for lease command")
}

func leaseChildEnv(parent []string, c leaseCredential) ([]string, error) {
	env := make([]string, 0, len(parent)+3)
	for _, setting := range parent {
		name, _, _ := strings.Cut(setting, "=")
		switch strings.ToUpper(name) {
		case "PGUSER", "PGPASSWORD", "PGPASSFILE", "PGSERVICE", "PGSERVICEFILE", "PGSSLPASSWORD", "DATABASE_URL",
			"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_CREDENTIAL_EXPIRATION", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE",
			"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
			"HUFU_LEASE_USERNAME", "HUFU_LEASE_PASSWORD", "HUFU_LEASE_TOKEN", "HUFU_SSH_OTP",
			"HUFU_IDENTITY_PASSPHRASE", "HUFU_IDENTITY_PASSPHRASE_FILE", "HUFU_KEK":
			continue
		}
		env = append(env, setting)
	}
	valid := func(value string) bool { return value != "" && !strings.ContainsRune(value, 0) }
	storageError := errors.New("invalid credential for task environment; task was not started")
	switch c.Engine {
	case "database":
		if !valid(c.Username) || !valid(c.Password) {
			return nil, storageError
		}
		env = append(env, "PGUSER="+c.Username, "PGPASSWORD="+c.Password)
	case "aws":
		var token struct {
			AccessKey     string `json:"access_key"`
			SecretKey     string `json:"secret_key"`
			SessionToken  string `json:"session_token"`
			SecurityToken string `json:"security_token"`
		}
		if json.Unmarshal([]byte(c.Token), &token) != nil {
			return nil, storageError
		}
		if token.SessionToken == "" {
			token.SessionToken = token.SecurityToken
		}
		if !valid(token.AccessKey) || !valid(token.SecretKey) || !valid(token.SessionToken) || (token.SecurityToken != "" && token.SecurityToken != token.SessionToken) {
			return nil, storageError
		}
		env = append(env, "AWS_ACCESS_KEY_ID="+token.AccessKey, "AWS_SECRET_ACCESS_KEY="+token.SecretKey, "AWS_SESSION_TOKEN="+token.SessionToken)
	case "ssh":
		if !valid(c.Token) {
			return nil, storageError
		}
		env = append(env, "HUFU_SSH_OTP="+c.Token)
		if valid(c.Username) {
			env = append(env, "HUFU_LEASE_USERNAME="+c.Username)
		}
	case "generic":
		for _, field := range []struct{ name, value string }{{"HUFU_LEASE_USERNAME", c.Username}, {"HUFU_LEASE_PASSWORD", c.Password}, {"HUFU_LEASE_TOKEN", c.Token}} {
			if field.value == "" {
				continue
			}
			if !valid(field.value) {
				return nil, storageError
			}
			env = append(env, field.name+"="+field.value)
		}
		if c.Username == "" && c.Password == "" && c.Token == "" {
			return nil, storageError
		}
	default:
		return nil, storageError
	}
	return env, nil
}
