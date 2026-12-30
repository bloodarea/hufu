// Restore validation compares a staged snapshot with supported product migrations before publication.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"

	"github.com/bloodarea/hufu/migrations"
)

// Only a versioned Hufu schema can be restored. Derive the expected columns
// from trusted embedded migrations for that version, rather than migrating an
// uploaded database or assuming its user_version is truthful. Additional
// columns are tolerated so older valid deployment snapshots remain restorable.
func validateRestoreSchema(ctx context.Context, db *sql.DB) error {
	current, latest, err := SchemaVersions(ctx, db)
	if err != nil {
		return err
	}
	if current < 1 || current > latest {
		return fmt.Errorf("sqlite: unsupported restore schema version %d", current)
	}
	files, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return err
	}
	reference, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	defer reference.Close()
	reference.SetMaxOpenConns(1)
	for _, name := range files[:current] {
		content, err := migrations.Files.ReadFile(name)
		if err != nil {
			return err
		}
		if _, err := reference.ExecContext(ctx, migrationSQL(name, string(content))); err != nil {
			return err
		}
	}
	expected, err := schemaColumns(ctx, reference)
	if err != nil {
		return err
	}
	actual, err := schemaColumns(ctx, db)
	if err != nil {
		return err
	}
	for table, columns := range expected {
		for column := range columns {
			if !actual[table][column] {
				return errors.New("sqlite: restore snapshot does not match its Hufu schema version")
			}
		}
	}
	// Required named indexes and triggers also belong to the versioned schema.
	// In particular, restoring a database without its append-only audit triggers
	// would silently discard a product invariant even with every column intact.
	objects, err := reference.QueryContext(ctx, `SELECT type,name,tbl_name FROM sqlite_schema WHERE type IN ('index','trigger') AND substr(name,1,7) <> 'sqlite_'`)
	if err != nil {
		return err
	}
	defer objects.Close()
	for objects.Next() {
		var kind, name, table string
		if err := objects.Scan(&kind, &name, &table); err != nil {
			return err
		}
		var present bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type=? AND name=? AND tbl_name=?)`, kind, name, table).Scan(&present); err != nil {
			return err
		}
		if !present {
			return errors.New("sqlite: restore snapshot lacks a required schema object")
		}
	}
	if err := objects.Err(); err != nil {
		return err
	}
	var table string
	if err := db.QueryRowContext(ctx, `SELECT "table" FROM pragma_foreign_key_check LIMIT 1`).Scan(&table); !errors.Is(err, sql.ErrNoRows) {
		if err != nil {
			return err
		}
		return errors.New("sqlite: restore snapshot has foreign key violations")
	}
	return nil
}

func schemaColumns(ctx context.Context, db *sql.DB) (map[string]map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT m.name,p.name FROM sqlite_schema m JOIN pragma_table_info(m.name) p WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns := make(map[string]map[string]bool)
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			return nil, err
		}
		if columns[table] == nil {
			columns[table] = make(map[string]bool)
		}
		columns[table][column] = true
	}
	return columns, rows.Err()
}
