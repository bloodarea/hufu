// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；每个新连接必须配置四项 PRAGMA。
// 仅管理连接与冻结迁移，不实现业务 CRUD，不记录凭据；审计表只能追加。
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/bloodarea/hufu/migrations"
	_ "modernc.org/sqlite" // Registers the pure-Go database/sql driver.
)

// Open opens a file-backed database and applies the embedded, idempotent schema.
// The caller owns the returned pool and must close it. Parent directories must
// already exist. Paths are encoded as file URIs, never interpreted as raw DSNs.
// In-memory databases are unsupported because they cannot provide WAL durability.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	if strings.TrimSpace(path) == "" || path == ":memory:" {
		return nil, fmt.Errorf("sqlite: a database file path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("sqlite: resolve database path: %w", err)
	}
	uriPath := filepath.ToSlash(absolute)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath // Windows drive-letter paths need file:///C:/...
	}
	uri := url.URL{Scheme: "file", Path: uriPath}
	query := url.Values{"mode": {"rwc"}}
	// modernc applies _pragma on EVERY driver.Open, including replacement and
	// concurrent pool connections. A one-time db.Exec would not protect them.
	for _, pragma := range []string{
		"busy_timeout=5000", "foreign_keys=ON", "journal_mode=WAL", "synchronous=FULL",
	} {
		query.Add("_pragma", pragma)
	}
	uri.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("sqlite: open database: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite: connect database: %w", err)
	}
	if err := Migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// Migrate applies each embedded SQL file once on a single connection.
//
// The frozen 001 baseline is deliberately idempotent (CREATE ... IF NOT EXISTS),
// but any additive migration after it uses ALTER TABLE ADD COLUMN, which SQLite
// rejects on the second run. Open applies the schema and runtime.open calls
// Migrate again, so replaying every file on every boot would break the second
// startup. Applied progress is tracked with PRAGMA user_version, which SQLite
// stores in the database header, so no business table is touched and the frozen
// baseline stays byte-identical.
//
// 001 still runs outside an explicit transaction because it sets connection
// PRAGMAs (journal_mode) that SQLite refuses inside one; it is safe to replay, so
// recording it is bookkeeping only. Every later file runs in one transaction
// together with the user_version bump, so a crash mid-migration cannot leave a
// half-applied schema that the next boot would try to apply again.
func Migrate(ctx context.Context, db *sql.DB) error {
	files, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return fmt.Errorf("sqlite: list migrations: %w", err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlite: acquire migration connection: %w", err)
	}
	defer conn.Close()
	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return err
	}
	if applied > len(files) {
		return fmt.Errorf("sqlite: database reports %d applied migrations but only %d are embedded", applied, len(files))
	}
	for index, name := range files {
		// Files run in lexical order, so user_version is the count already applied.
		if index < applied {
			continue
		}
		content, err := migrations.Files.ReadFile(name)
		if err != nil {
			return fmt.Errorf("sqlite: read migration %s: %w", name, err)
		}
		if name == baselineMigration {
			// The baseline sets connection PRAGMAs that SQLite rejects inside a
			// transaction, so it runs bare; it is idempotent by construction.
			if _, err := conn.ExecContext(ctx, string(content)); err != nil {
				return fmt.Errorf("sqlite: apply migration %s: %w", name, err)
			}
			if err := recordMigration(ctx, conn, index+1); err != nil {
				return err
			}
			continue
		}
		if strings.Contains(string(content), rebuildMarker) {
			// The file suspends and then restores foreign-key enforcement itself.
			// Restoring is retried on failure so a rejected rebuild cannot leave the
			// database accepting rows its constraints would otherwise refuse.
			if _, err := conn.ExecContext(ctx, string(content)); err != nil {
				_, _ = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
				return fmt.Errorf("sqlite: apply rebuild migration %s: %w", name, err)
			}
			if err := recordMigration(ctx, conn, index+1); err != nil {
				return err
			}
			continue
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("sqlite: begin migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(content)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("sqlite: apply migration %s: %w", name, err)
		}
		if err := recordMigration(ctx, tx, index+1); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("sqlite: commit migration %s: %w", name, err)
		}
	}
	return nil
}

const (
	// baselineMigration must keep running untransacted; see the note above.
	baselineMigration = "001_init.sql"
	// rebuildMarker tags a migration that drops and recreates a table other
	// tables reference. SQLite ignores PRAGMA foreign_keys inside a transaction,
	// so such a file cannot run in one: dropping the old table would cascade into
	// its dependents mid-rebuild. The file re-enables enforcement itself, and the
	// replacement is created and copied before the original is dropped, so a crash
	// leaves the rebuild undone rather than half-done.
	rebuildMarker = "-- hufu:rebuild"
)

// rowQuerier is satisfied by both *sql.Conn and *sql.Tx, so the same helpers
// serve the untransacted baseline and the transactional additive files.
type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// appliedMigrations reads the count of applied files from PRAGMA user_version.
// SQLite stores this header field itself, so the ledger never shares a table
// with business data: keeping it out of meta_config matters because callers and
// tests legitimately treat meta_config rows as business state.
func appliedMigrations(ctx context.Context, q rowQuerier) (int, error) {
	var version int
	if err := q.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return 0, fmt.Errorf("sqlite: read user_version: %w", err)
	}
	if version < 0 || version > len(mustMigrationNames()) {
		// An unknown version means the database was written by a different build;
		// refuse rather than guess which files already ran.
		if version != 0 {
			return 0, fmt.Errorf("sqlite: unsupported schema version %d", version)
		}
	}
	return version, nil
}

func mustMigrationNames() []string {
	files, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return nil
	}
	return files
}

// recordMigration advances user_version to the number of files applied so far.
func recordMigration(ctx context.Context, q rowQuerier, applied int) error {
	if _, err := q.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, applied)); err != nil {
		return fmt.Errorf("sqlite: record migration progress: %w", err)
	}
	return nil
}
