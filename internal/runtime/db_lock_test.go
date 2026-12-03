// The daemon holds a shared database lock; an operator mutation must not be able
// to take an exclusive one while it runs, and the lock must be released at exit.
package runtime

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/store/sqlite"
)

func TestRuntimeHoldsSharedDatabaseLockUntilShutdown(t *testing.T) {
	cfg := runtimeTestConfig(t, &testIdentityStore{})
	r, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.DataDir, "hufu.db")
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := sqlite.Acquire(ctx, path, sqlite.LockExclusive); err == nil {
		t.Fatal("exclusive lock granted while the runtime was running")
	}
	if err := r.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	lockCtx, lockCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer lockCancel()
	lock, err := sqlite.Acquire(lockCtx, path, sqlite.LockExclusive)
	if err != nil {
		t.Fatalf("exclusive lock after shutdown: %v", err)
	}
	_ = lock.Release()
}
