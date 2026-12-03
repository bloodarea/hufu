// Cross-process runtime lock shared by the daemon and the offline operator
// commands. The daemon holds a SHARED lock for its whole lifetime; backup/version
// also take SHARED, while restore/migrate/KEK rotation take EXCLUSIVE. Every
// command derives the lock path from the resolved database path, so a symlinked
// or relative invocation cannot produce a second, unrelated lock file.
// 注意事项：锁文件只承载操作系统锁，不写入任何字节；释放顺序必须先解锁再关闭。
package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LockMode selects the advisory lock strength requested on the database lock.
type LockMode int

const (
	// LockShared admits other readers and excludes an operator mutation.
	LockShared LockMode = iota
	// LockExclusive excludes both the running daemon and other operators.
	LockExclusive
)

func (m LockMode) String() string {
	if m == LockExclusive {
		return "exclusive"
	}
	return "shared"
}

// ErrLockBusy reports that another process currently holds an incompatible lock.
var ErrLockBusy = errors.New("sqlite: database lock is held by another process")

// lockPollInterval is deliberately short: operators sit in front of the command,
// and a stopped daemon releases its lock immediately on process exit.
const lockPollInterval = 120 * time.Millisecond

// LockPath returns `<db>.hufu.lock` for the resolved database path.
func LockPath(dbPath string) (string, error) {
	resolved, err := DatabasePath(dbPath)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(strings.ToLower(resolved), ".hufu.lock") {
		return "", errors.New("sqlite: database path must not be the lock file itself")
	}
	return resolved + ".hufu.lock", nil
}

// FileLock is an owned advisory lock. Release is idempotent.
type FileLock struct {
	file *os.File
	mode LockMode
	held bool
}

// Acquire blocks until the requested lock is granted or ctx ends. It is the
// only supported way for a command to reach the database file.
func Acquire(ctx context.Context, dbPath string, mode LockMode) (*FileLock, error) {
	if ctx == nil {
		return nil, errors.New("sqlite: lock context is required")
	}
	path, err := LockPath(dbPath)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open database lock: %w", err)
	}
	lock := &FileLock{file: file, mode: mode}
	reported := false
	for {
		if err := ctx.Err(); err != nil {
			_ = file.Close()
			return nil, err
		}
		granted, err := tryLockFile(file, mode == LockExclusive)
		if err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("sqlite: acquire %s database lock: %w", mode, err)
		}
		if granted {
			lock.held = true
			return lock, nil
		}
		// Report contention once so an operator sees why the command is waiting
		// instead of assuming it hung. The message contains no path or secrets.
		if !reported {
			reported = true
			_, _ = fmt.Fprintf(os.Stderr, "hufud: waiting for the running Hufu service to release the database lock\n")
		}
		select {
		case <-ctx.Done():
			_ = file.Close()
			return nil, ctx.Err()
		case <-time.After(lockPollInterval):
		}
	}
}

// TryAcquire makes exactly one attempt and returns ErrLockBusy when another
// process holds an incompatible lock. Tests and doctor-style probes use it.
func TryAcquire(dbPath string, mode LockMode) (*FileLock, error) {
	path, err := LockPath(dbPath)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open database lock: %w", err)
	}
	granted, err := tryLockFile(file, mode == LockExclusive)
	if err != nil || !granted {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrLockBusy
	}
	return &FileLock{file: file, mode: mode, held: true}, nil
}

// Mode reports the lock strength this handle owns.
func (l *FileLock) Mode() LockMode {
	if l == nil {
		return LockShared
	}
	return l.mode
}

// Release unlocks and closes the handle. Calling it twice is safe.
func (l *FileLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	if l.held {
		l.held = false
		if err := unlockFile(l.file); err != nil {
			_ = l.file.Close()
			l.file = nil
			return err
		}
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// lockFilePath is the shared rule used by backup destinations and lock paths.
func lockFilePath(dbPath string) (string, error) { return LockPath(dbPath) }

var _ = lockFilePath
var _ = filepath.Base
