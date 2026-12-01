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

// Migrate replays the embedded SQL files in lexical order on one connection.
// The frozen baseline is idempotent, so an interrupted application can safely
// retry. It includes connection PRAGMAs that must run outside a transaction;
// do not wrap this baseline in a transaction or silently strip its statements.
// Use Open to ensure every connection in the pool has the required PRAGMAs.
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
	for _, name := range files {
		content, err := migrations.Files.ReadFile(name)
		if err != nil {
			return fmt.Errorf("sqlite: read migration %s: %w", name, err)
		}
		if _, err := conn.ExecContext(ctx, string(content)); err != nil {
			return fmt.Errorf("sqlite: apply migration %s: %w", name, err)
		}
	}
	return nil
}
