// The native host keeps its window alive while the runtime drains and is replaced.
// Only the password-verified Admin route can queue maintenance. Keys and backups stay local.
package runtime

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/gui"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

// DesktopService owns the current runtime for a native window. A runtime is
// single-use: each restart recreates all workers, sessions and key consumers.
type DesktopService struct {
	ctx         context.Context
	worker      BackgroundWorker
	mu          sync.Mutex
	current     *Runtime
	done        chan struct{}
	closed      bool
	updates     chan gui.KEKRotationStatus
	updateQuit  chan struct{}
	updateArmed bool
}

func StartDesktopService(ctx context.Context, cfg Config) (*DesktopService, error) {
	if !cfg.DesktopMode {
		return nil, errors.New("runtime: native desktop mode is required")
	}
	r, err := Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	d := &DesktopService{ctx: ctx, worker: cfg.CredentialWorker, current: r, updates: make(chan gui.KEKRotationStatus, 1), updateQuit: make(chan struct{})}
	r.desktopService = d
	if err := r.Start(ctx); err != nil {
		return nil, errors.Join(err, r.Shutdown(context.Background()))
	}
	return d, nil
}

func (d *DesktopService) DesktopConfig() gui.DesktopConfig {
	d.mu.Lock()
	cfg := d.current.DesktopConfig()
	d.mu.Unlock()
	cfg.Context = d.ctx
	cfg.KEKRotationUpdates = d.updates
	cfg.UpdateQuit = d.updateQuit
	cfg.OnQuit = func() error { return d.Shutdown(context.Background()) }
	// Resolve the current runtime each time: rotation replaces the underlying
	// session authority, so a stale callback must not mint against the old grant.
	cfg.DesktopCapability = func() string {
		var grant string
		d.WithRuntime(func(r *Runtime) { grant = r.DesktopConfig().DesktopCapability() })
		return grant
	}
	cfg.TrayState = func() gui.TrayStatus {
		status := gui.KillSwitch
		d.WithRuntime(func(r *Runtime) { status = r.TrayStatus() })
		return status
	}
	cfg.OnKillSwitch = func(enable bool) error {
		err := errors.New("runtime: authenticated control console is unavailable")
		d.WithRuntime(func(r *Runtime) { err = r.OnKillSwitch(enable) })
		return err
	}
	return cfg
}

// WithRuntime lets a native callback complete a short DB operation before a
// shutdown can start. Dialogs and subprocesses must run outside the callback.
func (d *DesktopService) WithRuntime(fn func(*Runtime)) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.done != nil || d.current == nil || d.current.stopping.Load() {
		return false
	}
	fn(d.current)
	return true
}

func (d *DesktopService) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	d.closed = true
	done := d.done
	d.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	d.mu.Lock()
	r := d.current
	d.mu.Unlock()
	return r.Shutdown(ctx)
}

func (r *Runtime) desktopKEKAvailable() bool {
	if r.desktopService == nil || r.kekSource != kekSourceLocalFile || r.cfg.KEKVersion == math.MaxUint32 {
		return false
	}
	origin, err := url.Parse(r.adminURL)
	return err == nil && loopbackHostName(origin.Hostname())
}

func (r *Runtime) postDesktopKEKRotation(w http.ResponseWriter, req *http.Request) {
	if !r.desktopKEKAvailable() || !loopbackBootstrapRequest(req) {
		http.NotFound(w, req)
		return
	}
	ready := make(chan struct{})
	defer close(ready)
	if !r.desktopService.queueRotation(r, ready) {
		adminError(w, http.StatusConflict, "kek_rotation_busy")
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_ = http.NewResponseController(w).Flush()
}

func (d *DesktopService) queueRotation(r *Runtime, ready <-chan struct{}) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.done != nil || d.updateArmed || d.current != r || r.stopping.Load() || d.ctx.Err() != nil {
		return false
	}
	d.done = make(chan struct{})
	go func() {
		<-ready
		next, status := d.rotate(r)
		d.mu.Lock()
		defer d.mu.Unlock()
		d.current = next
		close(d.done)
		d.done = nil
		// Retain the most recent result if the native window has not started reading.
		select {
		case <-d.updates:
		default:
		}
		d.updates <- status
	}()
	return true
}

func (d *DesktopService) rotate(old *Runtime) (*Runtime, gui.KEKRotationStatus) {
	status := gui.KEKRotationStatus{Code: "drain_failed"}
	if err := old.Shutdown(context.Background()); err != nil || !old.shutdownDrained {
		// Retain the draining runtime for a later quit retry. Opening a new
		// control plane before the old workers exit would overlap database use.
		status.RestartFailed = true
		return old, status
	}
	rotationCtx, finishRotation := context.WithTimeout(d.ctx, 2*time.Minute)
	status = old.rotateLocalKEK(rotationCtx)
	finishRotation()
	if d.ctx.Err() != nil {
		return nil, status
	}

	// Reuse the existing TLS identities so the WebView trust pin and connected
	// devices stay valid. Reopen the database and re-read its KEK authority.
	cfg := old.cfg
	cfg.AdminAddr = old.adminListener.Addr().String()
	cfg.TunnelAddr = old.tunnelListener.Addr().String()
	cfg.CredentialWorker = d.worker
	cfg.IdentityFilePath, cfg.IdentityPassphrase = "", nil
	ctx, cancel := context.WithTimeout(d.ctx, cfg.DrainTimeout)
	defer cancel()
	next, err := OpenControlPlane(ctx, cfg)
	if err == nil {
		next.identity, next.cert, next.adminCert, next.fingerprint = old.identity, old.cert, old.adminCert, old.fingerprint
		next.desktopService = d
		err = next.Start(d.ctx)
		if err == nil {
			if status.Version == 0 {
				status.Version = next.cfg.KEKVersion
			}
			return next, status
		}
		_ = next.Shutdown(context.Background())
	}
	status.RestartFailed = true
	return nil, status
}

func (r *Runtime) rotateLocalKEK(ctx context.Context) gui.KEKRotationStatus {
	failure := func(code string) gui.KEKRotationStatus { return gui.KEKRotationStatus{Code: code} }
	lock, err := sqlite.TryAcquire(r.cfg.DatabasePath, sqlite.LockExclusive)
	if errors.Is(err, sqlite.ErrLockBusy) {
		return failure("lock_busy")
	}
	if err != nil {
		return failure("rotation_failed")
	}
	defer lock.Release()
	db, err := sqlite.OpenExisting(ctx, r.cfg.DatabasePath, false)
	if err != nil {
		return failure("rotation_failed")
	}
	defer db.Close()

	active := r.cfg.KEKVersion
	if recorded, found, err := sqlite.ActiveKEKVersion(ctx, db); err != nil || (found && recorded != active) {
		return failure("authority_changed")
	}
	var pending bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM device_bind_requests WHERE status='pending' AND expires_at>?)`, time.Now().Unix()).Scan(&pending); err != nil {
		return failure("rotation_failed")
	}
	if pending {
		return failure("pending_bindings")
	}
	dir, err := os.MkdirTemp(r.cfg.DataDir, "kek-rotation-")
	if err != nil {
		return failure("backup_failed")
	}
	if err := sqlite.Backup(ctx, db, filepath.Join(dir, "before-rotation.db")); err != nil {
		_ = os.Remove(dir) // Remove only an empty directory from this attempt.
		return failure("backup_failed")
	}
	keys := localRotationKeys{r.cfg.DataDir}
	target, err := keys.createNext(ctx, active)
	if err != nil {
		return failure("key_storage_failed")
	}
	// The new key must be durable before a transaction can reference it. Keep
	// any staged key even on an ambiguous commit error; retries use a fresh slot.
	result, err := sqlite.RotateKEK(ctx, db, sqlite.KEKRotation{
		OldKeys: keys, NewKeys: keys, SourceVersion: active, TargetVersion: target, RewrapCredentialHandles: true,
	})
	switch {
	case err == nil:
		return gui.KEKRotationStatus{Code: "rotated", Version: result.ToVersion}
	case errors.Is(err, sqlite.ErrPendingBindings):
		return failure("pending_bindings")
	case errors.Is(err, sqlite.ErrNoRotatableRows):
		return failure("nothing_to_rotate")
	default:
		return failure("rotation_failed")
	}
}

// Older local versions are read only by the offline migration, e.g. to recover
// a revocation handle left behind by a prior CLI rotation.
type localRotationKeys struct{ dir string }

func (k localRotationKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	keys, err := secret.NewFileKeyProvider(filepath.Join(k.dir, localKEKFileNameFor(version)), version)
	if err != nil {
		return nil, err
	}
	return keys.Key(ctx, version)
}

func (k localRotationKeys) createNext(ctx context.Context, active uint32) (uint32, error) {
	for version := active + 1; version > active; version++ {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		err := createLocalKEKFile(filepath.Join(k.dir, localKEKFileNameFor(version)))
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return version, err
	}
	return 0, secret.ErrUnsupportedKeyVersion
}
