//go:build windows

// helper_windows.go performs the update outside the loaded core DLL process.
// It waits for a verified graceful parent exit and exclusive package lock before replacement.
package update

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bloodarea/hufu/internal/version"
	"golang.org/x/sys/windows"
)

const lockName = ".hufu-update.lock"

func lockPackage(root string) (windows.Handle, error) {
	p := filepath.Join(root, lockName)
	if fi, e := os.Lstat(p); e == nil && isReparse(p, fi) {
		return 0, errors.New("update_lock_invalid")
	}
	ptr, e := windows.UTF16PtrFromString(p)
	if e != nil {
		return 0, e
	}
	return windows.CreateFile(ptr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}
func startHelper(root, stage string) error {
	if _, e := checkedStage(root, filepath.Base(stage)); e != nil {
		return e
	}
	exe, e := safePath(root, helperName)
	if e != nil {
		return e
	}
	cmd := exec.Command(exe, "--apply", filepath.Base(stage), strconv.Itoa(os.Getpid()))
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	if e = cmd.Start(); e != nil {
		return errors.New("update_helper_start_failed")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	tic := time.NewTicker(80 * time.Millisecond)
	defer tic.Stop()
	for {
		select {
		case <-done:
			return errors.New("update_helper_start_failed")
		case <-timer.C:
			return errors.New("update_helper_timeout")
		case <-tic.C:
			if fileExists(filepath.Join(stage, "helper-ready")) {
				return writeNew(filepath.Join(stage, "approved"), []byte("apply"))
			}
		}
	}
}
func parentHandle(pid uint32, root string) (windows.Handle, error) {
	h, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return 0, e
	}
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if e = windows.QueryFullProcessImageName(h, 0, &buf[0], &size); e != nil || !strings.EqualFold(windows.UTF16ToString(buf[:size]), filepath.Join(root, desktopExe)) {
		windows.CloseHandle(h)
		return 0, errors.New("update_parent_invalid")
	}
	return h, nil
}
func helperRoot() (string, error) {
	exe, e := os.Executable()
	if e != nil {
		return "", e
	}
	if !strings.EqualFold(filepath.Base(exe), "hufu-updater.exe") || !strings.EqualFold(filepath.Base(filepath.Dir(exe)), "runtime") {
		return "", errors.New("update_helper_location_invalid")
	}
	root := filepath.Dir(filepath.Dir(exe))
	fi, e := os.Lstat(root)
	if e != nil || !fi.IsDir() || isReparse(root, fi) {
		return "", errors.New("update_root_invalid")
	}
	return root, nil
}
func Run(args []string) error {
	root, e := helperRoot()
	if e != nil {
		return e
	}
	if len(args) == 1 && args[0] == "--recover" {
		lock, e := lockPackage(root)
		if e != nil {
			return errors.New("update_package_busy")
		}
		defer windows.CloseHandle(lock)
		return recoverTransaction(root)
	}
	if len(args) != 3 || args[0] != "--apply" {
		return errors.New("update_helper_usage")
	}
	stage, e := checkedStage(root, args[1])
	if e != nil {
		return e
	}
	pid, e := strconv.ParseUint(args[2], 10, 32)
	if e != nil || pid == 0 {
		return errors.New("update_parent_invalid")
	}
	h, e := parentHandle(uint32(pid), root)
	if e != nil {
		return e
	}
	defer windows.CloseHandle(h)
	plan, e := loadPlan(stage)
	if e != nil {
		return e
	}
	if _, e = readCurrent(root, plan); e != nil {
		return e
	}
	if e = writeNew(filepath.Join(stage, "helper-ready"), []byte("ready")); e != nil {
		return e
	}
	wait, e := windows.WaitForSingleObject(h, 180000)
	if e != nil || wait != windows.WAIT_OBJECT_0 || !fileExists(filepath.Join(stage, "approved")) {
		recordResult(root, "shutdown_not_confirmed")
		return errors.New("update_shutdown_not_confirmed")
	}
	var ec uint32
	if e = windows.GetExitCodeProcess(h, &ec); e != nil || ec != 0 {
		recordResult(root, "shutdown_not_confirmed")
		return errors.New("update_shutdown_not_confirmed")
	}
	lock, e := lockPackage(root)
	if e != nil {
		recordResult(root, "package_busy")
		_ = restartOld(root)
		return errors.New("update_package_busy")
	}
	tx, e := install(root, stage, plan)
	windows.CloseHandle(lock)
	if e != nil {
		recordResult(root, "install_failed")
		if !fileExists(filepath.Join(root, journalName)) {
			_ = restartOld(root)
		}
		return e
	}
	// Start the same portable host; the new GUI writes a bounded readiness marker
	// once the runtime is running and the native loop starts. No hard process kill.
	cmd := exec.Command(filepath.Join(root, desktopExe))
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "HUFU_UPDATE_STAGE="+filepath.Base(stage))
	if e = cmd.Start(); e != nil {
		return rollbackRestart(root, tx)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-exited:
			return rollbackRestart(root, tx)
		case <-timer.C:
			recordResult(root, "restart_unconfirmed")
			return errors.New("update_restart_unconfirmed")
		case <-tick.C:
			if fileExists(filepath.Join(stage, "new-ready")) {
				select {
				case <-exited:
					return rollbackRestart(root, tx)
				case <-time.After(time.Second):
				}
				recordResult(root, "installed")
				return nil
			}
		}
	}
}
func rollbackRestart(root string, tx transaction) error {
	lock, e := lockPackage(root)
	if e != nil {
		recordResult(root, "rollback_blocked")
		return e
	}
	e = tx.rollback()
	windows.CloseHandle(lock)
	if e != nil {
		recordResult(root, "rollback_failed")
		return e
	}
	recordResult(root, "rolled_back")
	return restartOld(root)
}
func restartOld(root string) error {
	cmd := exec.Command(filepath.Join(root, desktopExe))
	cmd.Dir = root
	if e := cmd.Start(); e != nil {
		return e
	}
	return cmd.Process.Release()
}

// MarkReady is called by the actual native desktop application-started event.
func MarkReady() {
	base := os.Getenv("HUFU_UPDATE_STAGE")
	if base == "" {
		return
	}
	exe, e := os.Executable()
	if e != nil || !strings.EqualFold(filepath.Base(exe), desktopExe) {
		return
	}
	root := filepath.Dir(exe)
	stage, e := checkedStage(root, base)
	if e != nil {
		return
	}
	p, e := loadPlan(stage)
	if e != nil || p.Target != version.Version || !fileExists(filepath.Join(stage, "approved")) {
		return
	}
	_ = writeNew(filepath.Join(stage, "new-ready"), []byte(version.Version))
}
