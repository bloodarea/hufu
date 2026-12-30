// Database maintenance from the console.
//
// `hufud db backup` and `hufud db restore` were the only ways to snapshot or
// restore a deployment, which is a terminal step an operator running the
// console cannot take. Backup is safe online — SQLite's own snapshot API copies
// a consistent file beside a live service — so it belongs in the console.
//
// Restore is deliberately narrower than the command: it writes a brand-new
// database file and never replaces the database a running service holds. The
// service keeps a shared lock on its own file, and silently swapping it under a
// live process is exactly the failure mode the command's `--output must not
// exist` rule exists to prevent. The console therefore offers download and
// upload-to-new-file, and tells the operator what to do with the result.
package runtime

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

// maxRestoreUpload bounds an uploaded snapshot. A deployment database is
// normally a few megabytes; this keeps a hostile upload from filling the data
// directory while still allowing a real one.
const maxRestoreUpload = 512 << 20

// getDatabaseBackup streams a consistent snapshot of the live database. The
// snapshot is written to a private temporary file and removed after it has been
// sent, so no operator-visible copy is left behind.
func (r *Runtime) getDatabaseBackup(w http.ResponseWriter, req *http.Request) {
	if r == nil || r.db == nil {
		adminError(w, http.StatusServiceUnavailable, "backup_unavailable")
		return
	}
	path, err := sqlite.DatabasePath(r.cfg.DatabasePath)
	if err != nil {
		adminError(w, http.StatusServiceUnavailable, "backup_unavailable")
		return
	}
	dir, err := os.MkdirTemp(r.cfg.DataDir, "hufu-backup-")
	if err != nil {
		adminError(w, http.StatusServiceUnavailable, "backup_unavailable")
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	snapshot := filepath.Join(dir, "snapshot.db")

	// The live service holds a shared lock on its own database, so taking a
	// shared lock here composes with it rather than blocking.
	lock, err := sqlite.Acquire(req.Context(), path, sqlite.LockShared)
	if err != nil {
		adminError(w, http.StatusServiceUnavailable, "backup_unavailable")
		return
	}
	defer func() { _ = lock.Release() }()
	if err := sqlite.Backup(req.Context(), r.db, snapshot); err != nil {
		adminError(w, http.StatusServiceUnavailable, "backup_unavailable")
		return
	}

	file, err := os.Open(snapshot)
	if err != nil {
		adminError(w, http.StatusServiceUnavailable, "backup_unavailable")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		adminError(w, http.StatusServiceUnavailable, "backup_unavailable")
		return
	}
	name := "hufu-backup-" + time.Now().UTC().Format("20060102-150405") + ".db"
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Cache-Control", "no-store")
	if _, err := io.Copy(w, file); err != nil {
		return
	}
}

// postDatabaseRestore validates an uploaded snapshot and writes it to a new file
// inside the data directory. It never replaces the live database.
func (r *Runtime) postDatabaseRestore(w http.ResponseWriter, req *http.Request) {
	if r == nil {
		adminError(w, http.StatusServiceUnavailable, "restore_unavailable")
		return
	}
	if req.ContentLength > maxRestoreUpload {
		adminError(w, http.StatusBadRequest, "invalid_snapshot")
		return
	}
	staged, err := os.MkdirTemp(r.cfg.DataDir, "hufu-restore-")
	if err != nil {
		adminError(w, http.StatusServiceUnavailable, "restore_unavailable")
		return
	}
	defer func() { _ = os.RemoveAll(staged) }()
	upload := filepath.Join(staged, "upload.db")
	if err := stageRestoreUpload(upload, req.Body, maxRestoreUpload); err != nil {
		if errors.Is(err, errInvalidRestoreUpload) {
			adminError(w, http.StatusBadRequest, "invalid_snapshot")
			return
		}
		adminError(w, http.StatusServiceUnavailable, "restore_unavailable")
		return
	}
	// A restore target must not already exist, matching the command's rule. The
	// name is derived from the upload time so repeated restores are distinct.
	target := filepath.Join(r.cfg.DataDir, "restored-"+time.Now().UTC().Format("20060102-150405")+".db")
	if err := sqlite.Restore(req.Context(), upload, target); err != nil {
		if strings.Contains(err.Error(), "already exists") {
			adminError(w, http.StatusConflict, "restore_target_exists")
			return
		}
		adminError(w, http.StatusBadRequest, "restore_failed")
		return
	}
	adminJSON(w, http.StatusOK, map[string]any{
		"path": target,
		// The console states what to do next instead of implying the swap has
		// already happened.
		"note": "restored into a new file; stop the service and point --database at it to use this snapshot",
	})
}

var errInvalidRestoreUpload = errors.New("invalid snapshot upload")

// stageRestoreUpload does not accumulate the uploaded database in memory. Create
// the actual Windows owner-only DACL (or POSIX mode) before any bytes are written.
func stageRestoreUpload(path string, src io.Reader, maxBytes int64) (err error) {
	var header [16]byte
	if _, err := io.ReadFull(src, header[:]); err != nil || !looksLikeSQLite(header[:]) || maxBytes < int64(len(header)) {
		return errInvalidRestoreUpload
	}
	file, err := identity.CreateOwnerOnlyFile(path)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, file.Close())
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if err := identity.CheckOwnerOnlyFile(file); err != nil {
		return err
	}
	if _, err := file.Write(header[:]); err != nil {
		return err
	}
	remaining := maxBytes - int64(len(header))
	n, err := io.Copy(file, io.LimitReader(src, remaining+1))
	if err != nil || n > remaining {
		return errInvalidRestoreUpload
	}
	return file.Sync()
}

// looksLikeSQLite checks the SQLite file header. The format begins with a fixed
// 16-byte magic string; anything else is refused before it is stored.
func looksLikeSQLite(raw []byte) bool {
	return len(raw) >= 16 && string(raw[:16]) == "SQLite format 3\x00"
}
