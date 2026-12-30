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

	admincmd "github.com/bloodarea/hufu/cmd/hufud/admin"
	"github.com/bloodarea/hufu/internal/runtime"
	"github.com/bloodarea/hufu/internal/version"
	"github.com/bloodarea/hufu/web"
	"github.com/spf13/cobra"
)

func main() {
	if code := runMain(); code != 0 {
		os.Exit(code)
	}
}

// The DLL host must receive the exit code so it can remove its native tray
// icon and release the instance guard before the process terminates.
// hufud is a service entry point, including intentional Explorer launches.
// Cobra's Windows Mousetrap otherwise sleeps five seconds and calls os.Exit
// before RunE when started by Explorer, which makes a GUI EXE vanish silently.
// The separately built hufu CLI keeps the library's normal CLI behavior.
func configureServiceCommand() { cobra.MousetrapHelpText = "" }

func runMain() int {
	configureServiceCommand()
	traceDesktopStartup(fmt.Sprintf("go: enter command argc=%d", len(os.Args)))
	// Guard ordinary executable launches too. A native DLL host should
	// already have populated argv from GetCommandLine, but do not panic
	// if an unusual embedding supplies no arguments.
	if len(os.Args) == 0 {
		exe, e := os.Executable()
		if e != nil {
			return 2
		}
		os.Args = []string{exe}
	}
	root := newRootCommand()
	traceDesktopStartup("go: root command constructed")
	root.SetArgs(serveArgs(os.Args[1:]))
	traceDesktopStartup("go: execute root")
	if err := root.Execute(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "hufud:", err)
		reportDesktopLaunchError(err)
		// Operator commands carry stable exit codes (usage, lock busy, target
		// exists, pending bindings) so scripts can branch without parsing text.
		return ExitCode(err)
	}
	return 0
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
	case "serve", "admin", "db", "kek", "completion", "help", "--help", "-h", "--version", "-v":
		return args
	}
	if strings.HasPrefix(args[0], "-") {
		return append([]string{"serve"}, args...)
	}
	return args
}

func newRootCommand() *cobra.Command {
	root := &cobra.Command{Use: "hufud", Short: "Hufu server", Version: version.CLI(), SilenceErrors: true, SilenceUsage: true}
	root.SetVersionTemplate("{{.Version}}\n")
	root.AddCommand(newServeCommand(), newAdminCommand())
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
			traceDesktopStartup("go: validate web resources")
			if err := web.ValidateRuntimeAssets(); err != nil {
				return err
			}
			cfg, err := runtime.LoadConfig()
			if err != nil {
				return err
			}
			if err := applyPortableDesktopDefaults(&cfg, webMode, dataDir); err != nil {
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
	if webMode || !cfg.DesktopMode {
		return runtime.Run(ctx, cfg)
	}
	traceDesktopStartup("go: start desktop backend")
	service, err := startDesktopServiceWithPortRecovery(ctx, cfg)
	if err != nil {
		return err
	}
	traceDesktopStartup("go: backend ready")
	err = runDesktop(ctx, service)
	shutdownErr := service.Shutdown(context.Background())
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
