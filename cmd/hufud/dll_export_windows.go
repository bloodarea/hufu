//go:build windows && cgo && hufu_dll_core

// Windows DLL build exports HufuRun for the desktop host launcher.
package main

import "C"
import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
)

//export HufuRun
func HufuRun() C.int {
	// A DLL is called by the native Windows GUI host, not a Go executable's
	// normal entry point. Initialise the argv from the process command line
	// rather than assuming the Go runtime supplied argv[0].
	initialArgc := len(os.Args)
	args, err := windows.DecomposeCommandLine(windows.UTF16PtrToString(windows.GetCommandLine()))
	if err != nil {
		traceDesktopStartup("go: cannot parse Windows command line")
		return 2
	}
	if len(args) == 0 {
		exe, e := os.Executable()
		if e != nil {
			traceDesktopStartup("go: cannot locate executable for argv")
			return 2
		}
		args = []string{exe}
	}
	os.Args = args
	traceDesktopStartup(fmt.Sprintf("go: DLL argc original=%d native=%d", initialArgc, len(args)))

	if !desktopHostAvailable() {
		exe, err := os.Executable()
		if err == nil && os.Getenv("HUFU_DATA_DIR") == "" {
			_ = os.Setenv("HUFU_DATA_DIR", filepath.Join(filepath.Dir(exe), "data"))
		}
		if os.Getenv("HUFU_ADMIN_ADDR") == "" {
			_ = os.Setenv("HUFU_ADMIN_ADDR", "127.0.0.1:48444")
		}
		if os.Getenv("HUFU_TUNNEL_ADDR") == "" {
			_ = os.Setenv("HUFU_TUNNEL_ADDR", "127.0.0.1:49444")
		}
	}
	return C.int(runMain())
}
