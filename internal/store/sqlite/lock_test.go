// 注意事项：锁用例只在 t.TempDir 内建独立锁文件；不触碰真实服务数据库。
package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	store "github.com/bloodarea/hufu/internal/store/sqlite"
)

// TestRuntimeLockSharedVersusExclusive proves the daemon/operator contract: two
// shared holders coexist, while an exclusive holder is refused until they release.
func TestRuntimeLockSharedVersusExclusive(t *testing.T) {
	database := filepath.Join(t.TempDir(), "hufu.db")
	lockPath, err := store.LockPath(database)
	if err != nil {
		t.Fatalf("LockPath: %v", err)
	}
	if filepath.Base(lockPath) != "hufu.db.hufu.lock" {
		t.Fatalf("lock path = %q, want <db>.hufu.lock", lockPath)
	}

	first, err := store.TryAcquire(database, store.LockShared)
	if err != nil {
		t.Fatalf("first shared lock: %v", err)
	}
	defer first.Release()
	second, err := store.TryAcquire(database, store.LockShared)
	if err != nil {
		t.Fatalf("second shared lock must coexist with the first: %v", err)
	}
	if _, err := store.TryAcquire(database, store.LockExclusive); !errors.Is(err, store.ErrLockBusy) {
		t.Fatalf("exclusive lock error = %v, want ErrLockBusy", err)
	}
	if err := second.Release(); err != nil {
		t.Fatalf("release second shared lock: %v", err)
	}
	// Release is idempotent so a deferred cleanup cannot fail twice.
	if err := second.Release(); err != nil {
		t.Fatalf("second release: %v", err)
	}
	if _, err := store.TryAcquire(database, store.LockExclusive); !errors.Is(err, store.ErrLockBusy) {
		t.Fatalf("exclusive lock must still be refused while a shared holder lives, got %v", err)
	}
	if err := first.Release(); err != nil {
		t.Fatalf("release first shared lock: %v", err)
	}
	exclusive, err := store.TryAcquire(database, store.LockExclusive)
	if err != nil {
		t.Fatalf("exclusive lock after release: %v", err)
	}
	defer exclusive.Release()
	if _, err := store.TryAcquire(database, store.LockShared); !errors.Is(err, store.ErrLockBusy) {
		t.Fatalf("shared lock must be refused while an exclusive holder lives, got %v", err)
	}
	// A second exclusive attempt is refused too.
	if _, err := store.TryAcquire(database, store.LockExclusive); !errors.Is(err, store.ErrLockBusy) {
		t.Fatalf("second exclusive lock accepted: %v", err)
	}
	if err := exclusive.Release(); err != nil {
		t.Fatalf("release exclusive: %v", err)
	}
	controller, err := store.TryAcquire(database, store.LockShared)
	if err != nil {
		t.Fatalf("shared lock after exclusive release: %v", err)
	}
	_ = controller.Release()
}

// TestRuntimeLockWaitsForContext proves Acquire honours the caller's deadline
// instead of blocking forever behind an exclusive holder.
func TestRuntimeLockWaitsForContext(t *testing.T) {
	database := filepath.Join(t.TempDir(), "hufu.db")
	exclusive, err := store.TryAcquire(database, store.LockExclusive)
	if err != nil {
		t.Fatalf("exclusive lock: %v", err)
	}
	defer exclusive.Release()

	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := store.Acquire(ctx, database, store.LockShared); err == nil {
		t.Fatal("Acquire returned a lock while an exclusive holder lived")
	}
	if elapsed := time.Since(started); elapsed < 200*time.Millisecond {
		t.Fatalf("Acquire gave up after %v, before the caller's deadline", elapsed)
	} else if elapsed > 3*time.Second {
		t.Fatalf("Acquire overran the caller's deadline: %v", elapsed)
	}

	// Once the holder releases, the waiting acquisition succeeds.
	if err := exclusive.Release(); err != nil {
		t.Fatal(err)
	}
	lock, err := store.Acquire(t.Context(), database, store.LockShared)
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	_ = lock.Release()
}

// TestLockPathRejectsDatabaseItself keeps a mistaken --database path from
// locking a file that the database layer also treats as a data file.
func TestLockPathRejectsDatabaseItself(t *testing.T) {
	if _, err := store.LockPath(""); err == nil {
		t.Fatal("empty database path accepted")
	}
	if _, err := store.LockPath(filepath.Join(t.TempDir(), "db.hufu.lock")); err == nil {
		t.Fatal("a lock file was accepted as the database path")
	}
}
