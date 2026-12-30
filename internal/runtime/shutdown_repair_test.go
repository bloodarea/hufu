// Shutdown regressions ensure unfinished workers retain the database and lock until they actually exit.
package runtime

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/store/sqlite"
)

// Simulate an outstanding worker without binding service ports or loading real
// credentials. A timeout is not a completed shutdown and must not free the
// shared database lock. A later shutdown call can wait for the same teardown.
func TestShutdownWaitsForWriterAfterCallerTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.db")
	lock, err := sqlite.Acquire(t.Context(), path, sqlite.LockShared)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlite.Open(t.Context(), path)
	if err != nil {
		_ = lock.Release()
		t.Fatal(err)
	}
	r := &Runtime{db: db, dbLock: lock, cfg: Config{DrainTimeout: 2 * time.Second}}
	r.started.Store(true)
	// Hold the worker count open until the test has checked the timeout state.
	r.workerWG.Add(1)
	finished := false
	defer func() {
		if !finished {
			r.workerWG.Done()
		}
		_ = r.Shutdown(context.Background())
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	err = r.Shutdown(ctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("incomplete shutdown returned %v", err)
	}
	if exclusive, err := sqlite.TryAcquire(path, sqlite.LockExclusive); !errors.Is(err, sqlite.ErrLockBusy) {
		if exclusive != nil {
			_ = exclusive.Release()
		}
		t.Fatalf("exclusive maintenance lock acquired during drain: %v", err)
	}
	if err := db.PingContext(t.Context()); err != nil {
		t.Fatalf("database closed before writer finished: %v", err)
	}
	r.workerWG.Done()
	finished = true
	if err := r.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown retry: %v", err)
	}
	if !r.shutdownDrained {
		t.Fatal("completed shutdown not marked drained")
	}
	exclusive, err := sqlite.TryAcquire(path, sqlite.LockExclusive)
	if err != nil {
		t.Fatalf("lock not released after drain: %v", err)
	}
	_ = exclusive.Release()
	if err := db.PingContext(t.Context()); err == nil {
		t.Fatal("database still open after shutdown")
	}
}

// KEK rotation must not restart the control plane while a stopped runtime's
// previous writer is still active. Retain the draining runtime so desktop quit
// can retry shutdown, rather than pretending there is no runtime to close.
func TestDesktopRotationDoesNotRestartUndrainedRuntime(t *testing.T) {
	old := &Runtime{cfg: Config{DrainTimeout: 20 * time.Millisecond}}
	old.started.Store(true)
	old.workerWG.Add(1)
	defer func() {
		old.workerWG.Done()
		if err := old.Shutdown(context.Background()); err != nil {
			t.Errorf("complete drain: %v", err)
		}
	}()
	d := &DesktopService{ctx: t.Context(), current: old}
	next, status := d.rotate(old)
	if next != old || !status.RestartFailed || status.Code != "drain_failed" {
		t.Fatalf("rotation did not retain draining runtime: retained=%t status=%+v", next == old, status)
	}
}
