//go:build windows && !nogui

// Preserve Windows' invisible resize frame; adapted from Magpie's mainframe_windows.go.
package gui

import (
	"sync/atomic"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/w32"
)

var mainHwnd atomic.Uintptr

func mainFrameCalc(hwnd uintptr, msg uint32, wParam, lParam uintptr) (uintptr, bool) {
	if msg != w32.WM_NCCALCSIZE || wParam == 0 || lParam == 0 || hwnd == 0 || hwnd != mainHwnd.Load() {
		return 0, false
	}
	if uint32(w32.GetWindowLong(hwnd, w32.GWL_STYLE))&w32.WS_THICKFRAME == 0 || w32.IsZoomed(hwnd) {
		return 0, false
	}
	rect := *(**w32.RECT)(unsafe.Pointer(&lParam))
	top := rect.Top
	w32.DefWindowProc(hwnd, msg, wParam, lParam)
	rect.Top = top
	return 0, true
}

// mainFrameHit explicitly reserves the top resize band while page content extends to the top.
// Left/right/bottom retain the OS frame from mainFrameCalc; Wails handles page dragging.
func mainFrameHit(hwnd uintptr, msg uint32, wParam, lParam uintptr) (uintptr, bool) {
	if msg != w32.WM_NCHITTEST || hwnd == 0 || hwnd != mainHwnd.Load() || w32.IsZoomed(hwnd) || uint32(w32.GetWindowLong(hwnd, w32.GWL_STYLE))&w32.WS_THICKFRAME == 0 {
		return 0, false
	}
	rect := w32.GetWindowRect(hwnd)
	x, y := int32(int16(lParam&0xffff)), int32(int16((lParam>>16)&0xffff))
	band := int32(w32.GetSystemMetrics(w32.SM_CYSIZEFRAME) + w32.GetSystemMetrics(w32.SM_CXPADDEDBORDER))
	if band < 4 {
		band = 4
	}
	if x < rect.Left || x >= rect.Right || y < rect.Top || y >= rect.Top+band {
		return 0, false
	}
	if x < rect.Left+band {
		return w32.HTTOPLEFT, true
	}
	if x >= rect.Right-band {
		return w32.HTTOPRIGHT, true
	}
	return w32.HTTOP, true
}
func desktopWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) (uintptr, bool) {
	if r, ok := mainFrameCalc(hwnd, msg, wParam, lParam); ok {
		return r, true
	}
	return mainFrameHit(hwnd, msg, wParam, lParam)
}

// wndProc keeps Wails' dispatch window alive until the asynchronous runtime
// drain has completed. DefWindowProc(WM_CLOSE) would otherwise destroy it even
// when ShouldQuit returns false, stranding the later app.Quit dispatch.
func (s *desktopShell) wndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) (uintptr, bool) {
	if msg == w32.WM_CLOSE && w32.GetWindowText(hwnd) == "__wails_hidden_mainthread" {
		s.requestQuit()
		return 0, true
	}
	return desktopWndProc(hwnd, msg, wParam, lParam)
}

func keepResizeFrame(window *application.WebviewWindow) {
	reframe := func(*application.WindowEvent) {
		application.InvokeAsync(func() {
			h := uintptr(window.NativeWindow())
			if h == 0 || mainHwnd.Swap(h) == h {
				return
			}
			w32.SetWindowPos(h, 0, 0, 0, 0, 0, w32.SWP_NOMOVE|w32.SWP_NOSIZE|w32.SWP_NOZORDER|w32.SWP_NOACTIVATE|w32.SWP_FRAMECHANGED)
		})
	}
	window.OnWindowEvent(events.Common.WindowRuntimeReady, reframe)
	window.OnWindowEvent(events.Windows.WebViewNavigationCompleted, reframe)
	window.OnWindowEvent(events.Common.WindowShow, reframe)
}
