//go:build windows && !nogui

// COM apartment tests protect the native lifecycle without starting Wails' global event loop.
package gui

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestDesktopCOMThread(t *testing.T) {
	// testing runs tests on worker goroutines, outside Wails' init-time COM thread.
	release, err := lockDesktopCOMThread()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	thread := windows.GetCurrentThreadId()
	getApartment := windows.NewLazySystemDLL("ole32.dll").NewProc("CoGetApartmentType")
	var apartment, qualifier uint32
	hresult, _, _ := getApartment.Call(uintptr(unsafe.Pointer(&apartment)), uintptr(unsafe.Pointer(&qualifier)))
	if int32(hresult) < 0 || (apartment != 0 && apartment != 3) {
		t.Fatalf("expected STA COM apartment, HRESULT=0x%08X apartment=%d", uint32(hresult), apartment)
	}
	// S_FALSE (already initialized STA) also owns a matching CoUninitialize.
	nestedRelease, err := lockDesktopCOMThread()
	if err != nil {
		t.Fatal(err)
	}
	nestedRelease()
	for range 50 {
		runtime.Gosched()
		if got := windows.GetCurrentThreadId(); got != thread {
			t.Fatalf("desktop moved from OS thread %d to %d", thread, got)
		}
	}
}
