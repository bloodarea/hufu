//go:build windows && cgo && hufu_dll_core

// Windows DLL build exports HufuRun so the CLI core can be hosted by the native launcher.
package main

import "C"

//export HufuRun
func HufuRun() C.int {
	main()
	return 0
}
