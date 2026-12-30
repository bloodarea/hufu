//go:build !windows

// Cross-process database lock on POSIX: the daemon holds a shared lock while
// maintenance commands take an exclusive one, so a rotation never runs against
// a live writer. Non-blocking so callers keep their own deadlines.
package sqlite

import (
	"errors"
	"os"
	"syscall"
)

// tryLockFile uses the advisory flock(2) semantics: LOCK_SH admits other readers
// and blocks an exclusive holder, LOCK_EX excludes everyone. LOCK_NB keeps the
// caller in control of the wait loop (and of its context deadline).
func tryLockFile(file *os.File, exclusive bool) (bool, error) {
	operation := syscall.LOCK_SH
	if exclusive {
		operation = syscall.LOCK_EX
	}
	err := syscall.Flock(int(file.Fd()), operation|syscall.LOCK_NB)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return false, err
}

func unlockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
