// Command hufud starts the Admin HTTPS and independent mTLS tunnel service.
// Secrets and private identity material remain server-side and are never logged.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	admincmd "github.com/bloodarea/hufu/cmd/hufud/admin"
	"github.com/bloodarea/hufu/internal/runtime"
	"github.com/spf13/cobra"
)

func main() {
	root := newRootCommand()
	root.SetArgs(serveArgs(os.Args[1:]))
	if err := root.Execute(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "hufud:", err)
		// Operator commands carry stable exit codes (usage, lock busy, target
		// exists, pending bindings) so scripts can branch without parsing text.
		os.Exit(ExitCode(err))
	}
}

// serveArgs makes a bare invocation serve.
//
// On Windows the operator double-clicks the executable, so it starts with no
// arguments at all; typing flags without a sub-command is the same intent. Only
// an explicit help request keeps its own meaning, and every real sub-command is
// passed through untouched. `serve` itself stays a first-class command, so both
// `hufud` and `hufud serve` run the service.
//
// The sub-command list is deliberately explicit: guessing from a prefix would
// route an operand such as a mistyped name into serve. A test walks the real
// command tree and fails when a command is missing from this list.
func serveArgs(args []string) []string {
	if len(args) == 0 {
		return []string{"serve"}
	}
	switch args[0] {
	case "serve", "admin", "bootstrap", "db", "kek", "completion", "help", "--help", "-h":
		return args
	}
	if strings.HasPrefix(args[0], "-") {
		return append([]string{"serve"}, args...)
	}
	return args
}

func newRootCommand() *cobra.Command {
	root := &cobra.Command{Use: "hufud", Short: "Hufu server", SilenceErrors: true, SilenceUsage: true}
	root.AddCommand(newServeCommand(), newAdminCommand(), newBootstrapCommand())
	// Operator surface: database maintenance and KEK rotation. Registered as a
	// separate call so a concurrent edit to the line above stays independent.
	root.AddCommand(newDBCommand(), newKEKCommand())
	return root
}

func newServeCommand() *cobra.Command {
	var webMode bool
	var dataDir, databasePath, adminAddr, tunnelAddr string
	command := &cobra.Command{
		Use:   "serve",
		Short: "Run the Hufu service",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := runtime.LoadConfig()
			if err != nil {
				return err
			}
			if dataDir != "" {
				cfg.DataDir = dataDir
			}
			if databasePath != "" {
				cfg.DatabasePath = databasePath
			}
			if adminAddr != "" {
				cfg.AdminAddr = adminAddr
			}
			if tunnelAddr != "" {
				cfg.TunnelAddr = tunnelAddr
			}
			// Desktop mode is claimed only when this build actually links the native
			// host AND the operator did not ask for --web. A headless build run without
			// --web still serves the HTTPS console to anyone who can reach the port,
			// so it must never inherit the passwordless desktop entry.
			cfg.DesktopMode = !webMode && desktopHostAvailable()
			return serve(cmd.Context(), cfg, webMode)
		},
	}
	command.Flags().BoolVar(&webMode, "web", false, "run the headless HTTPS web console")
	command.Flags().StringVar(&dataDir, "data-dir", "", "service data directory")
	command.Flags().StringVar(&databasePath, "database", "", "SQLite database path")
	command.Flags().StringVar(&adminAddr, "admin-listen", "", "Admin HTTPS listen address (default 127.0.0.1:8443)")
	command.Flags().StringVar(&tunnelAddr, "tunnel-listen", "", "business mTLS tunnel listen address (default :9443)")
	return command
}

func newAdminCommand() *cobra.Command {
	return &cobra.Command{
		Use:                "admin",
		Short:              "Manage local device enrollment requests",
		DisableFlagParsing: true,
		Args:               cobra.ArbitraryArgs,
		SilenceErrors:      true,
		SilenceUsage:       true,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := runtime.LoadConfig()
			if err != nil {
				return err
			}
			// The parent disables flag parsing so sub-commands keep their own
			// argument shape. That means a delegated --data-dir would otherwise
			// reach the child unparsed and be rejected, so accept it here and
			// apply it before the datastore and KEK are opened.
			value, remaining := adminDataDirArg(args)
			args = remaining
			if value != "" {
				cfg.DataDir = value
				cfg.DatabasePath = ""
			}
			r, err := runtime.OpenControlPlane(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = r.Shutdown(context.Background()) }()
			sub := admincmd.NewCommand(r.BindingService())
			// The bootstrap step needs the KEK-backed runtime that is already open
			// here, so it receives the live instance. Lifecycle stays with the
			// outer defer: the command must not shut the shared runtime down.
			sub.AddCommand(admincmd.NewInitCommand(r))
			sub.SetArgs(args)
			sub.SetOut(cmd.OutOrStdout())
			sub.SetErr(cmd.ErrOrStderr())
			return sub.ExecuteContext(cmd.Context())
		},
	}
}

func serve(parent context.Context, cfg runtime.Config, webMode bool) error {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := runtime.Open(ctx, cfg)
	if err != nil {
		return err
	}
	if err = r.Start(ctx); err != nil {
		_ = r.Shutdown(context.Background())
		return err
	}
	if webMode {
		return r.Wait(ctx)
	}
	err = runDesktopOrWeb(ctx, r)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	shutdownErr := r.Shutdown(shutdownCtx)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		err = nil
	}
	return errors.Join(err, shutdownErr)
}

// adminDataDirArg extracts `--data-dir` from the delegated admin arguments and
// removes it, so the sub-command never receives a flag it does not define.
func adminDataDirArg(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--data-dir" && i+1 < len(args):
			value := args[i+1]
			return value, append(append([]string{}, args[:i]...), args[i+2:]...)
		case strings.HasPrefix(args[i], "--data-dir="):
			value := strings.TrimPrefix(args[i], "--data-dir=")
			return value, append(append([]string{}, args[:i]...), args[i+1:]...)
		}
	}
	return "", args
}
