// 注意事项：只用 t.TempDir 内独立数据库与文件；断言恢复/备份绝不覆盖既有文件。
package sqlite_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	store "github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/bloodarea/hufu/migrations"
)

func TestRestoreRequiresSupportedHufuSchema(t *testing.T) {
	dir := t.TempDir()
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		name     string
		version  int
		baseline bool
		valid    bool
	}{
		{"foreign", 0, false, false},
		{"false_version", latest, false, false},
		{"old_baseline", 1, true, true},
		{"missing_trigger", 1, true, false},
		{"future", latest + 1, true, false},
	} {
		t.Run(spec.name, func(t *testing.T) {
			source := filepath.Join(dir, spec.name+"-source.db")
			if err := os.WriteFile(source, nil, 0600); err != nil {
				t.Fatal(err)
			}
			db, err := store.OpenExisting(t.Context(), source, false)
			if err != nil {
				t.Fatal(err)
			}
			if spec.baseline {
				schema, err := migrations.Files.ReadFile("001_init.sql")
				if err != nil {
					t.Fatal(err)
				}
				mustExec(t, db, string(schema))
				if spec.name == "missing_trigger" {
					mustExec(t, db, `DROP TRIGGER audit_logs_no_delete`)
				}
			} else {
				mustExec(t, db, `CREATE TABLE innocent (item TEXT)`)
			}
			mustExec(t, db, fmt.Sprintf(`PRAGMA user_version=%d`, spec.version))
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, spec.name+"-restored.db")
			err = store.Restore(t.Context(), source, target)
			if !spec.valid {
				if err == nil {
					t.Fatal("accepted unsupported schema")
				}
				if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("failed restore published a file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			restored, err := store.Open(t.Context(), target)
			if err != nil {
				t.Fatalf("older restored schema cannot migrate: %v", err)
			}
			defer restored.Close()
			current, _, err := store.SchemaVersions(t.Context(), restored)
			if err != nil || current != latest {
				t.Fatalf("migration after restore: %d %v", current, err)
			}
		})
	}
}

// TestBackupRefusesExistingDestination proves an operator cannot silently
// destroy an earlier snapshot: the destination and every sidecar must be absent.
func TestBackupRefusesExistingDestination(t *testing.T) {
	db := openTestDB(t)
	destination := filepath.Join(t.TempDir(), "snapshot.db")
	if err := os.WriteFile(destination, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Backup(t.Context(), db, destination); err == nil {
		t.Fatal("backup overwrote an existing destination")
	} else if !containsFragment(err.Error(), "already exists") {
		t.Fatalf("unexpected refusal reason: %v", err)
	}
	if data, err := os.ReadFile(destination); err != nil || string(data) != "occupied" {
		t.Fatalf("existing destination changed: %q err=%v", data, err)
	}

	// A sidecar name is also a conflict: a half-copied WAL must not be replaced.
	walDestination := filepath.Join(t.TempDir(), "snapshot.db")
	if err := os.WriteFile(walDestination+"-wal", []byte("wal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Backup(t.Context(), db, walDestination); err == nil {
		t.Fatal("backup accepted a destination whose WAL sidecar exists")
	}

	// A reserved sidecar suffix is rejected outright.
	if err := store.Backup(t.Context(), db, filepath.Join(t.TempDir(), "db.hufu.lock")); err == nil {
		t.Fatal("backup accepted a reserved lock-file name")
	}
}

// TestRestoreCreatesOnlyNewFiles proves restore never replaces the service
// database and never accepts an existing output.
func TestRestoreCreatesOnlyNewFiles(t *testing.T) {
	db := openTestDB(t)
	mustExec(t, db, `INSERT INTO meta_config (key,value,updated_at) VALUES ('marker','snapshot',1)`)
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "snapshot.db")
	if err := store.Backup(t.Context(), db, snapshot); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	restored := filepath.Join(dir, "restored.db")
	if err := store.Restore(t.Context(), snapshot, restored); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	restoredDB, err := store.OpenExisting(t.Context(), restored, true)
	if err != nil {
		t.Fatalf("open restored: %v", err)
	}
	defer restoredDB.Close()
	var value string
	if err := restoredDB.QueryRowContext(t.Context(), `SELECT value FROM meta_config WHERE key='marker'`).Scan(&value); err != nil {
		t.Fatalf("read restored marker: %v", err)
	}
	if value != "snapshot" {
		t.Fatalf("restored marker = %q", value)
	}

	// Restoring over an existing file must fail and leave it untouched.
	occupied := filepath.Join(dir, "occupied.db")
	if err := os.WriteFile(occupied, []byte("live-service-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Restore(t.Context(), snapshot, occupied); err == nil {
		t.Fatal("restore overwrote an existing database")
	} else if !containsFragment(err.Error(), "already exists") {
		t.Fatalf("unexpected restore refusal: %v", err)
	}
	data, err := os.ReadFile(occupied)
	if err != nil || string(data) != "live-service-db" {
		t.Fatalf("restore modified the existing database: %q err=%v", data, err)
	}

	// A corrupt snapshot must be refused before the destination is published.
	corrupt := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "from-corrupt.db")
	if err := store.Restore(t.Context(), corrupt, output); err == nil {
		t.Fatal("restore accepted a corrupt snapshot")
	} else if !errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(output); statErr == nil {
			t.Fatal("failed restore published an output file")
		}
	}
}

// TestSchemaVersionsAndMigrationBackup proves the version report matches the
// embedded migrations and that a backup taken before migrating is complete.
func TestSchemaVersionsAndMigrationBackup(t *testing.T) {
	db := openTestDB(t)
	current, latest, err := store.SchemaVersions(t.Context(), db)
	if err != nil {
		t.Fatalf("SchemaVersions: %v", err)
	}
	if current != latest {
		t.Fatalf("fresh database version = %d, latest = %d", current, latest)
	}
	computed, err := store.LatestSchemaVersion()
	if err != nil || computed != latest {
		t.Fatalf("LatestSchemaVersion = %d err=%v, want %d", computed, err, latest)
	}
	mustExec(t, db, `INSERT INTO audit_logs (ts,action,decision) VALUES (1,'schema.backup_probe','INFO')`)

	// A snapshot of a migrated schema is complete and independently openable.
	backupPath := filepath.Join(t.TempDir(), "schema-snapshot.db")
	if err := store.Backup(t.Context(), db, backupPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	backupDB, err := store.OpenExisting(t.Context(), backupPath, true)
	if err != nil {
		t.Fatalf("open schema snapshot: %v", err)
	}
	defer backupDB.Close()
	var rows int
	if err := backupDB.QueryRowContext(t.Context(),
		`SELECT count(*) FROM audit_logs WHERE action='schema.backup_probe'`).Scan(&rows); err != nil {
		t.Fatalf("read backup audit row: %v", err)
	}
	if rows != 1 {
		t.Fatalf("schema snapshot is missing rows: %d", rows)
	}
	backupCurrent, backupLatest, err := store.SchemaVersions(t.Context(), backupDB)
	if err != nil || backupCurrent != latest || backupLatest != latest {
		t.Fatalf("backup schema versions = %d/%d err=%v", backupCurrent, backupLatest, err)
	}

	// With no pending migration the backup-first entry point is a no-op: it must
	// not publish a snapshot for a schema it did not change.
	unused := filepath.Join(t.TempDir(), "no-pending.db")
	if err := store.MigrateWithBackup(t.Context(), db, unused); err != nil {
		t.Fatalf("MigrateWithBackup on a current schema: %v", err)
	}
	if _, err := os.Stat(unused); err == nil {
		t.Fatal("MigrateWithBackup wrote a backup although no migration was pending")
	}
	if err := store.MigrateWithBackup(t.Context(), db, ""); err == nil {
		t.Fatal("MigrateWithBackup accepted an empty backup path")
	}
}

// containsFragment keeps the assertions readable without pulling in strings
// for a single substring check.
func containsFragment(value, fragment string) bool {
	for i := 0; i+len(fragment) <= len(value); i++ {
		if value[i:i+len(fragment)] == fragment {
			return true
		}
	}
	return false
}
