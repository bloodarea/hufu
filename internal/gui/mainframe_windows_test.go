//go:build windows && !nogui

// Win32 frame tests create a real window and verify WM_NCCALCSIZE plus all resize edges; hit tests run by direct same-thread interception to avoid cross-thread SendMessage blocking when the owning thread is not pumping messages.
package gui

import (
	"runtime"
	"testing"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/w32"
	"golang.org/x/sys/windows"
)

var frameTestProc = windows.NewCallback(func(h, msg, w, l uintptr) uintptr {
	if result, ok := desktopWndProc(h, uint32(msg), w, l); ok {
		return result
	}
	if msg == w32.WM_NCCALCSIZE && w != 0 {
		return 0
	}
	return w32.DefWindowProc(h, uint32(msg), w, l)
})

func frameTestWindow(t *testing.T) uintptr {
	t.Helper()
	cls, _ := windows.UTF16PtrFromString("HufuFramelessRegression")
	wc := w32.WNDCLASSEX{WndProc: frameTestProc, Instance: w32.GetModuleHandle(""), ClassName: cls}
	wc.Size = uint32(unsafe.Sizeof(wc))
	w32.RegisterClassEx(&wc)
	title, _ := windows.UTF16PtrFromString("Hufu native frame test")
	h := w32.CreateWindowEx(0, cls, title, w32.WS_OVERLAPPEDWINDOW, 100, 100, 800, 600, 0, 0, wc.Instance, nil)
	if h == 0 {
		t.Fatal("native test window creation failed")
	}
	t.Cleanup(func() { w32.DestroyWindow(h) })
	return h
}
func nativeHit(h uintptr, x, y int) uintptr {
	lParam := uintptr(uint32(uint16(int16(y)))<<16 | uint32(uint16(int16(x))))
	// t.Run executes each subtest in a separate goroutine. The test window belongs
	// to the locked parent goroutine's thread, which is waiting in t.Run and does
	// not pump messages; cross-thread SendMessage would therefore block forever.
	// Exercise the interceptor directly and delegate unhandled edges to the native
	// default procedure without synchronously dispatching back to the window.
	if result, handled := mainFrameHit(h, w32.WM_NCHITTEST, 0, lParam); handled {
		return result
	}
	return w32.DefWindowProc(h, w32.WM_NCHITTEST, 0, lParam)
}
func TestWindowsFramelessFourEdgeResizeHitTests(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer mainHwnd.Store(0)
	h := frameTestWindow(t)
	mainHwnd.Store(h)
	w32.SetWindowPos(h, 0, 0, 0, 0, 0, w32.SWP_NOMOVE|w32.SWP_NOSIZE|w32.SWP_NOZORDER|w32.SWP_NOACTIVATE|w32.SWP_FRAMECHANGED)
	r := w32.GetWindowRect(h)
	cx, cy := w32.ClientToScreen(h, 0, 0)
	if cx <= int(r.Left) || cy != int(r.Top) {
		t.Fatalf("incorrect client frame origin x=%d,y=%d", cx, cy)
	}
	mx, my := int(r.Left+r.Right)/2, int(r.Top+r.Bottom)/2
	for _, tc := range []struct {
		name string
		x, y int
		want uintptr
	}{
		{"left", int(r.Left), my, w32.HTLEFT}, {"right", int(r.Right) - 1, my, w32.HTRIGHT}, {"bottom", mx, int(r.Bottom) - 1, w32.HTBOTTOM}, {"top", mx, int(r.Top) + 1, w32.HTTOP},
		{"top-left", int(r.Left) + 1, int(r.Top) + 1, w32.HTTOPLEFT}, {"top-right", int(r.Right) - 1, int(r.Top) + 1, w32.HTTOPRIGHT}, {"bottom-right", int(r.Right) - 1, int(r.Bottom) - 1, w32.HTBOTTOMRIGHT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeHit(h, tc.x, tc.y); got != tc.want {
				t.Fatalf("hit=%d want=%d", got, tc.want)
			}
		})
	}
	other := frameTestWindow(t)
	if _, handled := mainFrameHit(other, w32.WM_NCHITTEST, 0, 0); handled {
		t.Fatal("unowned window was intercepted")
	}
	if _, handled := mainFrameCalc(h, w32.WM_NCCALCSIZE, 0, 0); handled {
		t.Fatal("invalid NCCALCSIZE intercepted")
	}
}
