//go:build windows && cgo && hufu_dll_core && !nogui && hufu_desktop_release

// Windows DLL build exports tray actions for the desktop host.
package main

import "C"
import "github.com/bloodarea/hufu/internal/gui"

//export HufuTrayAction
func HufuTrayAction(action C.int) C.int {
	return C.int(gui.NativeTrayAction(int(action)))
}
