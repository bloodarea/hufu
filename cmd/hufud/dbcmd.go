// `hufud db ...` implements the offline database operator surface described by
// the closure-gap report §2.3/§4.7: read the schema version, take an online
// snapshot, restore into a brand-new file and run a backup-first migration.
//
// Locking contract: the daemon holds a SHARED lock on `<db>.hufu.lock` for its
// lifetime. `db version` and `db backup` take SHARED (they may run beside a live
// daemon); `db restore` and `db migrate` take EXCLUSIVE and therefore wait for
// the service to stop. No command opens the database outside this lock.
// 注意事项：命令不得打印任何密钥材料；备份/恢复路径必须是新文件，绝不覆盖既有文件。
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bloodarea/hufu/internal/runtime"
	"github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/spf13/cobra"
)

// Operator exit codes. They are stable so scripts can branch on them instead of
// parsing messages: 0 success, 1 generic failure, 2 usage, 3 lock held, 4 refused
// because the target already exists, 5 pending bindings block a KEK rotation.
const (
	exitOK           = 0
	exitFailure      = 1
	exitUsage        = 2
	exitLocked       = 3
	exitTargetExists = 4
	exitPendingBinds = 5
)

// operatorError carries a stable exit code and a message safe for a terminal.
type operatorError struct {
	code int
	msg  string
	err  error
}

func (e *operatorError) Error() string {
	if e == nil {
		return ""
	}
	if e.msg == "" && e.err != nil {
		return e.err.Error()
	}
	if e.err == nil {
		return e.msg
	}
	return e.msg + ": " + e.err.Error()
}

func (e *operatorError) Unwrap() error { return e.err }

func operatorErrorf(code int, format string, args ...any) error {
	return &operatorError{code: code, msg: fmt.Sprintf(format, args...)}
}

// ExitCode maps operator failures onto the documented exit codes.
func ExitCode(err error) int {
	if err == nil {
		return exitOK
	}
	var opErr *operatorError
	if errors.As(err, &opErr) {
		return opErr.code
	}
	if errors.Is(err, sqlite.ErrLockBusy) {
		return exitLocked
	}
	if errors.Is(err, sqlite.ErrPendingBindings) {
		return exitPendingBinds
	}
	return exitFailure
}

func resolveOperatorDatabase(cmd *cobra.Command) (string, error) {
	cfg, err := runtime.LoadConfig()
	if err != nil {
		return "", operatorErrorf(exitUsage, "无法读取配置: %v", err)
	}
	normalized, err := cfg.NormalizedForOperators()
	if err != nil {
		return "", operatorErrorf(exitUsage, "配置无效: %v", err)
	}
	return normalized.DatabasePath, nil
}

// newDBCommand builds the `hufud db` tree.
func newDBCommand() *cobra.Command {
	var databasePath string
	database := func(cmd *cobra.Command) (string, error) {
		if databasePath != "" {
			return databasePath, nil
		}
		return resolveOperatorDatabase(cmd)
	}
	db := &cobra.Command{
		Use:           "db",
		Short:         "Inspect, snapshot, restore and migrate the service database",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	db.PersistentFlags().StringVar(&databasePath, "database", "", "SQLite database path (default: configured Hufu database)")

	db.AddCommand(
		&cobra.Command{
			Use:   "version",
			Short: "Report the current schema version and the newest this build supports",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				path, err := database(cmd)
				if err != nil {
					return err
				}
				return runDBVersion(cmd.Context(), cmd.OutOrStdout(), path)
			},
		},
		newDBBackupCommand(database),
		newDBRestoreCommand(database),
		newDBMigrateCommand(database),
	)
	return db
}

func runDBVersion(ctx context.Context, out io.Writer, path string) error {
	resolved, err := sqlite.DatabasePath(path)
	if err != nil {
		return operatorErrorf(exitUsage, "数据库路径无效: %v", err)
	}
	latest, err := sqlite.LatestSchemaVersion()
	if err != nil {
		return operatorErrorf(exitFailure, "无法读取内置迁移清单: %v", err)
	}
	lock, err := sqlite.Acquire(ctx, resolved, sqlite.LockShared)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	if _, statErr := os.Stat(resolved); errors.Is(statErr, os.ErrNotExist) {
		if _, err := fmt.Fprintf(out, "database: %s\ncurrent schema version: none (file does not exist yet)\nlatest supported version: %d\n", resolved, latest); err != nil {
			return err
		}
		return nil
	}
	db, err := sqlite.OpenExisting(ctx, resolved, true)
	if err != nil {
		return operatorErrorf(exitFailure, "无法只读打开数据库: %v", err)
	}
	defer db.Close()
	current, supported, err := sqlite.SchemaVersions(ctx, db)
	if err != nil {
		return operatorErrorf(exitFailure, "无法读取 schema 版本: %v", err)
	}
	pending := supported - current
	if _, err := fmt.Fprintf(out, "database: %s\ncurrent schema version: %d\nlatest supported version: %d\npending migrations: %d\n",
		resolved, current, supported, maxInt(pending, 0)); err != nil {
		return err
	}
	if current > supported {
		if _, err := fmt.Fprintf(out, "WARNING: the database is newer than this build; upgrade the binary instead of migrating down.\n"); err != nil {
			return err
		}
	}
	kek, found, err := sqlite.ActiveKEKVersion(ctx, db)
	switch {
	case err == nil && found:
		if _, err := fmt.Fprintf(out, "active KEK version: %d (from meta_config)\n", kek); err != nil {
			return err
		}
	case err == nil:
		if _, err := fmt.Fprintf(out, "active KEK version: not recorded (database never rotated)\n"); err != nil {
			return err
		}
	default:
		// A pre-migration database may not have meta_config at all.
		if _, err := fmt.Fprintf(out, "active KEK version: unknown (%v)\n", err); err != nil {
			return err
		}
	}
	return nil
}

func newDBBackupCommand(database func(*cobra.Command) (string, error)) *cobra.Command {
	var output string
	command := &cobra.Command{
		Use:   "backup",
		Short: "Write an online snapshot to a new file (safe beside a running service)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(output) == "" {
				return operatorErrorf(exitUsage, "--output is required: backups never overwrite an existing file")
			}
			path, err := database(cmd)
			if err != nil {
				return err
			}
			return runDBBackup(cmd.Context(), cmd.OutOrStdout(), path, output)
		},
	}
	command.Flags().StringVar(&output, "output", "", "destination file for the snapshot (must not exist)")
	return command
}

func runDBBackup(ctx context.Context, out io.Writer, path, output string) error {
	resolved, err := sqlite.DatabasePath(path)
	if err != nil {
		return operatorErrorf(exitUsage, "数据库路径无效: %v", err)
	}
	if _, err := os.Stat(resolved); err != nil {
		return operatorErrorf(exitFailure, "数据库不存在: %v", err)
	}
	lock, err := sqlite.Acquire(ctx, resolved, sqlite.LockShared)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	db, err := sqlite.OpenExisting(ctx, resolved, true)
	if err != nil {
		return operatorErrorf(exitFailure, "无法只读打开数据库: %v", err)
	}
	defer db.Close()
	if err := sqlite.Backup(ctx, db, output); err != nil {
		if strings.Contains(err.Error(), "already exists") {
			return operatorErrorf(exitTargetExists, "拒绝覆盖既有文件: %v", err)
		}
		return operatorErrorf(exitFailure, "备份失败: %v", err)
	}
	_, err = fmt.Fprintf(out, "backup written: %s\n", output)
	return err
}

func newDBRestoreCommand(database func(*cobra.Command) (string, error)) *cobra.Command {
	var backupPath, output string
	command := &cobra.Command{
		Use:   "restore",
		Short: "Restore a snapshot into a brand-new database file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(backupPath) == "" {
				return operatorErrorf(exitUsage, "--backup is required: the snapshot to read")
			}
			if strings.TrimSpace(output) == "" {
				return operatorErrorf(exitUsage, "--output is required: restore never overwrites a service database")
			}
			path, err := database(cmd)
			if err != nil {
				return err
			}
			return runDBRestore(cmd.Context(), cmd.OutOrStdout(), path, backupPath, output)
		},
	}
	command.Flags().StringVar(&backupPath, "backup", "", "existing snapshot to restore from")
	command.Flags().StringVar(&output, "output", "", "new database file to create (must not exist)")
	return command
}

func runDBRestore(ctx context.Context, out io.Writer, path, backupPath, output string) error {
	resolved, err := sqlite.DatabasePath(path)
	if err != nil {
		return operatorErrorf(exitUsage, "数据库路径无效: %v", err)
	}
	// The exclusive lock is taken on the target database so a running service
	// cannot be writing to the same file while a restore replaces its contents.
	lock, err := sqlite.Acquire(ctx, resolved, sqlite.LockExclusive)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	if err := sqlite.Restore(ctx, backupPath, output); err != nil {
		if strings.Contains(err.Error(), "already exists") {
			return operatorErrorf(exitTargetExists, "拒绝覆盖既有文件: %v", err)
		}
		return operatorErrorf(exitFailure, "恢复失败: %v", err)
	}
	_, err = fmt.Fprintf(out, "restored %s -> %s\n", backupPath, output)
	return err
}

func newDBMigrateCommand(database func(*cobra.Command) (string, error)) *cobra.Command {
	var backupPath string
	var force bool
	command := &cobra.Command{
		Use:   "migrate",
		Short: "Apply pending migrations offline, after taking a snapshot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !force && strings.TrimSpace(backupPath) == "" {
				return operatorErrorf(exitUsage, "--backup is required: migrations refuse to run without a fresh snapshot")
			}
			path, err := database(cmd)
			if err != nil {
				return err
			}
			return runDBMigrate(cmd.Context(), cmd.OutOrStdout(), path, backupPath, force)
		},
	}
	command.Flags().StringVar(&backupPath, "backup", "", "new file to snapshot the current database into before migrating")
	command.Flags().BoolVar(&force, "force", false, "skip the mandatory snapshot (not recommended)")
	return command
}

func runDBMigrate(ctx context.Context, out io.Writer, path, backupPath string, force bool) error {
	resolved, err := sqlite.DatabasePath(path)
	if err != nil {
		return operatorErrorf(exitUsage, "数据库路径无效: %v", err)
	}
	if _, err := os.Stat(resolved); err != nil {
		return operatorErrorf(exitFailure, "数据库不存在: %v", err)
	}
	lock, err := sqlite.Acquire(ctx, resolved, sqlite.LockExclusive)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	// OpenRuntime applies migrations; its built-in pre-upgrade hook is left to the
	// explicit MigrateWithBackup below so the operator sees exactly one snapshot.
	db, err := sqlite.OpenExisting(ctx, resolved, false)
	if err != nil {
		return operatorErrorf(exitFailure, "无法打开数据库: %v", err)
	}
	current, _, err := sqlite.SchemaVersions(ctx, db)
	if err != nil {
		_ = db.Close()
		return operatorErrorf(exitFailure, "无法读取 schema 版本: %v", err)
	}
	if !force && backupPath != "" {
		if err := sqlite.Backup(ctx, db, backupPath); err != nil {
			_ = db.Close()
			if strings.Contains(err.Error(), "already exists") {
				return operatorErrorf(exitTargetExists, "拒绝覆盖既有备份: %v", err)
			}
			return operatorErrorf(exitFailure, "迁移前备份失败: %v", err)
		}
		if _, err := fmt.Fprintf(out, "pre-upgrade snapshot: %s\n", backupPath); err != nil {
			_ = db.Close()
			return err
		}
	}
	if err := sqlite.Migrate(ctx, db); err != nil {
		_ = db.Close()
		return operatorErrorf(exitFailure, "迁移失败（数据库保持原状）: %v", err)
	}
	after, _, err := sqlite.SchemaVersions(ctx, db)
	_ = db.Close()
	if err != nil {
		return operatorErrorf(exitFailure, "迁移后无法读取 schema 版本: %v", err)
	}
	_, err = fmt.Fprintf(out, "migrated schema %d -> %d\n", current, after)
	return err
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
