// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；每个运行连接必须配置四项 PRAGMA。
// 仅管理连接与冻结迁移，不记录凭据；审计表只能追加。
package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bloodarea/hufu/migrations"
)

// DatabasePath resolves existing symlinks so SQLite and the runtime lock agree
// on the database and its sidecars. A new database requires an existing parent.
func DatabasePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || path == ":memory:" {
		return "", errors.New("sqlite: a database file path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err == nil {
		info, err := os.Stat(resolved)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("sqlite: database path must be a regular file")
		}
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// A dangling symlink must not cause SQLite to create an unguarded target.
	if _, err := os.Lstat(absolute); !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("sqlite: cannot resolve database file")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

func fileURI(path, mode string, pragmas ...string) string {
	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath // Windows drive-letter paths need file:///C:/...
	}
	query := url.Values{"mode": {mode}, "_pragma": pragmas}
	return (&url.URL{Scheme: "file", Path: uriPath, RawQuery: query.Encode()}).String()
}

func openFile(ctx context.Context, path, mode string, pragmas ...string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", fileURI(path, mode, pragmas...))
	if err != nil {
		return nil, fmt.Errorf("sqlite: open database: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: connect database: %w", err)
	}
	return db, nil
}

var runtimePragmas = []string{"busy_timeout=5000", "foreign_keys=ON", "journal_mode=WAL", "synchronous=FULL"}

// Open opens a file-backed database and applies the embedded schema. It is the
// low-level entry point. The daemon uses OpenRuntime for pre-upgrade backups.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	return openAndMigrate(ctx, path, false)
}

// OpenRuntime opens the service database and backs up existing state before
// applying a pending migration. The caller holds the runtime database lock.
func OpenRuntime(ctx context.Context, path string) (*sql.DB, error) {
	return openAndMigrate(ctx, path, true)
}

func openAndMigrate(ctx context.Context, path string, preBackup bool) (*sql.DB, error) {
	path, err := DatabasePath(path)
	if err != nil {
		return nil, err
	}
	db, err := openFile(ctx, path, "rwc", runtimePragmas...)
	if err != nil {
		return nil, err
	}
	var before func(int) error
	if preBackup {
		before = func(version int) error {
			if version == 0 {
				// The serialized migration checks whether version 0 has any schema.
				var count int
				if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&count); err != nil || count == 0 {
					return err
				}
			}
			backupPath := fmt.Sprintf("%s.schema-v%d-%d.backup", path, version, time.Now().UTC().UnixNano())
			if err := Backup(ctx, db, backupPath); err != nil {
				return fmt.Errorf("sqlite: automatic pre-upgrade backup: %w", err)
			}
			return nil
		}
	}
	if err := migrate(ctx, db, before); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// OpenExisting opens an existing database without applying migrations. A
// read-only connection may read a live SQLite WAL snapshot.
func OpenExisting(ctx context.Context, path string, readOnly bool) (*sql.DB, error) {
	path, err := DatabasePath(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	if readOnly {
		return openFile(ctx, path, "ro", "busy_timeout=5000", "query_only=ON")
	}
	return openFile(ctx, path, "rw", "busy_timeout=5000", "foreign_keys=ON", "synchronous=FULL")
}

// SchemaVersions reports the database header version and the latest version
// understood by this build. Reporting a newer database is safe without opening
// it for migration.
func SchemaVersions(ctx context.Context, db *sql.DB) (current, latest int, err error) {
	files, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return 0, 0, err
	}
	err = db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&current)
	return current, len(files), err
}

// Migrate applies all pending embedded migrations in one transaction.
func Migrate(ctx context.Context, db *sql.DB) error { return migrate(ctx, db, nil) }

// MigrateWithBackup publishes a snapshot before the first pending migration.
// The caller holds an exclusive runtime lock and owns db.
func MigrateWithBackup(ctx context.Context, db *sql.DB, backupPath string) error {
	if strings.TrimSpace(backupPath) == "" {
		return errors.New("sqlite: pre-upgrade backup path is required")
	}
	return migrate(ctx, db, func(int) error { return Backup(ctx, db, backupPath) })
}

func migrate(ctx context.Context, db *sql.DB, before func(int) error) error {
	files, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return fmt.Errorf("sqlite: list migrations: %w", err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlite: acquire migration connection: %w", err)
	}
	defer conn.Close()
	// The 003 table rebuild would cascade-delete password rows if enforcement
	// were on. This setting is local to the pinned connection and cannot be
	// changed inside a transaction. Validate all foreign keys before commit.
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		discard(conn)
		return err
	}
	defer func() {
		if _, err := conn.ExecContext(context.Background(), `PRAGMA foreign_keys=ON`); err != nil {
			discard(conn)
		}
	}()
	return writeTransaction(ctx, conn, func() error {
		var applied int
		if err := conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&applied); err != nil {
			return fmt.Errorf("sqlite: read user_version: %w", err)
		}
		if applied < 0 || applied > len(files) {
			return fmt.Errorf("sqlite: unsupported schema version %d (latest %d)", applied, len(files))
		}
		if applied == len(files) {
			return nil
		}
		if before != nil {
			// The IMMEDIATE transaction excludes other writers while the source
			// snapshot is taken from a separate read connection.
			if err := before(applied); err != nil {
				return err
			}
		}
		for _, name := range files[applied:] {
			content, err := migrations.Files.ReadFile(name)
			if err != nil {
				return fmt.Errorf("sqlite: read migration %s: %w", name, err)
			}
			if _, err := conn.ExecContext(ctx, migrationSQL(name, string(content))); err != nil {
				return fmt.Errorf("sqlite: apply migration %s: %w", name, err)
			}
		}
		var table string
		err := conn.QueryRowContext(ctx, `SELECT "table" FROM pragma_foreign_key_check LIMIT 1`).Scan(&table)
		if err == nil {
			return errors.New("sqlite: migration would leave foreign key violations")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("sqlite: check migrated foreign keys: %w", err)
		}
		if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, len(files))); err != nil {
			return fmt.Errorf("sqlite: record migration progress: %w", err)
		}
		return nil
	})
}

// Keep the embedded files intact. Only the known connection settings from the
// frozen baseline and 003 rebuild are handled outside the transaction above.
func migrationSQL(name, content string) string {
	var settings []string
	switch name {
	case "001_init.sql":
		settings = []string{"PRAGMA journal_mode = WAL;", "PRAGMA synchronous = FULL;", "PRAGMA busy_timeout = 5000;", "PRAGMA foreign_keys = ON;"}
	case "003_admin_auth_envelope_check.sql":
		settings = []string{"PRAGMA foreign_keys = OFF;", "PRAGMA foreign_keys = ON;"}
	}
	for _, setting := range settings {
		content = strings.ReplaceAll(content, "\n"+setting, "\n")
	}
	return content
}

func writeTransaction(ctx context.Context, conn *sql.Conn, work func() error) error {
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("sqlite: begin write transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			if _, err := conn.ExecContext(context.Background(), `ROLLBACK`); err != nil {
				discard(conn)
			}
		}
	}()
	if err := work(); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("sqlite: commit write transaction: %w", err)
	}
	committed = true
	return nil
}

func discard(conn *sql.Conn) { _ = conn.Raw(func(any) error { return driver.ErrBadConn }) }
