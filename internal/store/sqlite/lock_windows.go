//go:build windows

// Cross-process database lock on Windows: a shared LockFileEx range admits the
// daemon while an exclusive range admits one maintenance command at a time.
// Non-blocking so callers keep their own deadlines.
package sqlite

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// errLockViolation is the Win32 status returned when a non-blocking LockFileEx
// conflicts with a lock another handle already owns.
var errLockViolation = windows.ERROR_LOCK_VIOLATION

// tryLockFile maps mode onto LockFileEx. A shared lock is LockFileEx without
// LOCKFILE_EXCLUSIVE_LOCK, which still excludes an exclusive holder. The byte
// range is fixed at [0,1) so every Hufu process contends on the same record.
func tryLockFile(file *os.File, exclusive bool) (bool, error) {
	var flags uint32 = windows.LOCKFILE_FAIL_IMMEDIATELY
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	var overlapped windows.Overlapped
	err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &overlapped)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, errLockViolation) {
		return false, nil
	}
	return false, err
}

func unlockFile(file *os.File) error {
	var overlapped windows.Overlapped
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
}
