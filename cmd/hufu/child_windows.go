//go:build windows

// Resolve the standard npm.cmd installation through Node, avoiding shell
// interpolation while retaining npm's Windows entry point behavior.
package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func newChildCommand(ctx context.Context, args []string) (*exec.Cmd, error) {
	path, err := exec.LookPath(args[0])
	if err != nil {
		return nil, errors.New("cannot locate child executable")
	}
	extension := strings.ToLower(filepath.Ext(path))
	if extension != ".cmd" && extension != ".bat" {
		return exec.CommandContext(ctx, path, args[1:]...), nil
	}
	if strings.ToLower(strings.TrimSuffix(filepath.Base(path), extension)) != "npm" {
		return nil, errors.New("unsupported child script")
	}
	cli := filepath.Join(filepath.Dir(path), "node_modules", "npm", "bin", "npm-cli.js")
	if info, e := os.Stat(cli); e != nil || info.IsDir() {
		return nil, errors.New("cannot locate npm Node entry point")
	}
	node := filepath.Join(filepath.Dir(path), "node.exe")
	if _, e := os.Stat(node); e != nil {
		node, e = exec.LookPath("node")
		if e != nil {
			return nil, errors.New("cannot locate Node executable")
		}
	}
	return exec.CommandContext(ctx, node, append([]string{cli}, args[1:]...)...), nil
}
