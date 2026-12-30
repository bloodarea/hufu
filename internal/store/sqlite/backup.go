// SQLite snapshots contain credential envelopes and password hashes. Restrict
// staging permissions before writing any bytes and publish without replacing.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	modernc "modernc.org/sqlite"

	"github.com/bloodarea/hufu/internal/identity"
)

// Backup copies one complete SQLite snapshot, including pages in the WAL, into
// a validated standalone file. The destination and its sidecars must be absent.
func Backup(ctx context.Context, db *sql.DB, destination string) error {
	return backup(ctx, db, destination, false)
}

func backup(ctx context.Context, db *sql.DB, destination string, restoring bool) error {
	if strings.TrimSpace(destination) == "" {
		return errors.New("sqlite: backup destination is required")
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal", ".hufu.lock"} {
		if strings.HasSuffix(strings.ToLower(destination), suffix) {
			return errors.New("sqlite: backup destination uses a reserved sidecar name")
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".hufu.lock"} {
		if _, err := os.Lstat(destination + suffix); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return err
			}
			return errors.New("sqlite: backup destination or sidecar already exists")
		}
	}
	stage, err := createBackupStage(filepath.Dir(destination))
	if err != nil {
		return fmt.Errorf("sqlite: create private backup workspace: %w", err)
	}
	defer os.RemoveAll(stage)
	file := filepath.Join(stage, "snapshot")
	// Pre-create the staged file with the owner-only policy so the SQLite copy
	// inherits it. Creating it inside copySnapshot would leave the driver's own
	// default DACL in place, and the check below would (correctly) reject it.
	if err := precreatePrivateStage(file); err != nil {
		return fmt.Errorf("sqlite: create private snapshot: %w", err)
	}
	if err := copySnapshot(ctx, db, file); err != nil {
		return fmt.Errorf("sqlite: copy online snapshot: %w", err)
	}
	if err := finalizeSnapshot(ctx, file, restoring); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return publishSnapshot(file, destination)
}

func copySnapshot(ctx context.Context, db *sql.DB, file string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(raw any) (err error) {
		copy, err := raw.(interface {
			NewBackup(string) (*modernc.Backup, error)
		}).NewBackup(
			fileURI(file, "rwc", "busy_timeout=5000", "synchronous=FULL"))
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, copy.Finish()) }()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			more, err := copy.Step(128)
			if err != nil || !more {
				return err
			}
		}
	})
}

func finalizeSnapshot(ctx context.Context, path string, restoring bool) error {
	// A backup of a WAL database may inherit its journal mode. Force a standalone
	// database before publishing only the main file.
	db, err := openFile(ctx, path, "rw", "journal_mode=DELETE", "synchronous=FULL")
	if err != nil {
		return err
	}
	var mode, integrity string
	modeErr := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode)
	checkErr := db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&integrity)
	var schemaErr error
	if restoring && modeErr == nil && checkErr == nil && integrity == "ok" {
		schemaErr = validateRestoreSchema(ctx, db)
	}
	if err := errors.Join(modeErr, checkErr, schemaErr, db.Close()); err != nil {
		return fmt.Errorf("sqlite: verify backup: %w", err)
	}
	if mode != "delete" || integrity != "ok" {
		return errors.New("sqlite: backup did not pass standalone integrity verification")
	}
	return syncPrivateSnapshot(path)
}

// Restore validates a snapshot by copying it into a new database and checking
// the copy. It never opens the destination for writing if it already exists.
func Restore(ctx context.Context, snapshot, destination string) error {
	db, err := OpenExisting(ctx, snapshot, true)
	if err != nil {
		return err
	}
	defer db.Close()
	return backup(ctx, db, destination, true)
}

// precreatePrivateStage creates the staging file with owner-only permissions
// before any snapshot bytes exist, so the file never appears with a wider ACL.
func precreatePrivateStage(path string) error {
	file, err := identity.CreateOwnerOnlyFile(path)
	if err != nil {
		return err
	}
	return file.Close()
}

// createBackupStage creates a fresh owner-only directory beside the destination
// so the snapshot never exists with inherited permissions.
func createBackupStage(parent string) (string, error) {
	dir, err := os.MkdirTemp(parent, ".hufu-backup-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// syncPrivateSnapshot verifies the staged file is owner-only before it is
// published and flushes its bytes to stable storage.
func syncPrivateSnapshot(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := identity.CheckOwnerOnlyFile(file); err != nil {
		return err
	}
	return file.Sync()
}

// publishSnapshot links the completed snapshot into place without ever
// replacing an existing file, then removes the staged directory.
func publishSnapshot(staged, destination string) error {
	if err := os.Link(staged, destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("sqlite: backup destination or sidecar already exists")
		}
		// Filesystems without hard links fall back to a checked copy.
		if err := copyPrivateFile(staged, destination); err != nil {
			return err
		}
	}
	_ = os.RemoveAll(filepath.Dir(staged))
	return nil
}

func copyPrivateFile(source, destination string) error {
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := identity.CreateOwnerOnlyFile(destination)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	if err := errors.Join(copyErr, out.Sync(), out.Close()); err != nil {
		_ = os.Remove(destination)
		return err
	}
	return nil
}
