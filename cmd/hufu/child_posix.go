//go:build !windows

// POSIX executables and npm shebang scripts are started without a shell.
package main

import (
	"context"
	"os/exec"
)

func newChildCommand(ctx context.Context, args []string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, args[0], args[1:]...), nil
}
