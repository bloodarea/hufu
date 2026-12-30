// Runner lifecycle precautions: execute Git only with the isolated environment;
// callers must close the session on every exit path to revoke local capability
// access, remove temporary credentials, and close the loopback listener.
package gitexec

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"time"
)

// CommandResult captures the bounded output from a Git command. Git packfiles
// flow over HTTP streams; this result only captures command diagnostics.
type CommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}

// RunGit executes the system Git binary with an isolated Environment. It never
// mutates caller config files; callers must defer env.Cleanup().
func RunGit(ctx context.Context, env *Environment, dir string, args ...string) (CommandResult, error) {
	if ctx == nil || env == nil {
		return CommandResult{}, ErrInvalidConfig
	}
	started := time.Now()
	command := exec.CommandContext(ctx, "git", args...)
	command.Dir = dir
	command.Env = env.Env()
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := CommandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: commandExitCode(command, err), Duration: time.Since(started)}
	if err != nil {
		return result, fmt.Errorf("git %v: %w", args, err)
	}
	return result, nil
}

func commandExitCode(command *exec.Cmd, err error) int {
	if err == nil {
		return 0
	}
	if command.ProcessState != nil {
		return command.ProcessState.ExitCode()
	}
	return -1
}

// Session couples one forwarder and one temporary Git environment. Close is
// idempotent and removes the config before closing the loopback listener.
type Session struct {
	Forwarder   *Forwarder
	Environment *Environment
}

// SessionConfig starts a complete local execution session.
type SessionConfig struct {
	ForwarderConfig
}

// NewSession starts the loopback bridge and creates its isolated Git config.
func NewSession(config SessionConfig) (*Session, error) {
	forwarder, err := NewForwarder(config.ForwarderConfig)
	if err != nil {
		return nil, err
	}
	environment, err := NewEnvironment(RewriteConfig{UpstreamURL: config.UpstreamURL, LocalURL: forwarder.LocalURL(), LocalCap: forwarder.LocalCap()})
	if err != nil {
		_ = forwarder.Close()
		return nil, err
	}
	return &Session{Forwarder: forwarder, Environment: environment}, nil
}

// RunGit executes Git using the session's environment.
func (s *Session) RunGit(ctx context.Context, dir string, args ...string) (CommandResult, error) {
	if s == nil {
		return CommandResult{}, ErrInvalidConfig
	}
	return RunGit(ctx, s.Environment, dir, args...)
}

// Close cleans up both temporary config and the loopback listener.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	configErr := s.Environment.Cleanup()
	serverErr := s.Forwarder.Close()
	if configErr != nil {
		return configErr
	}
	return serverErr
}
