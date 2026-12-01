//go:build !windows || nogui

// Headless builds deliberately reject native desktop startup so runtime can select the browser host; callers must handle ErrDesktopUnsupported instead of assuming a window exists.
package gui

// RunDesktop is unavailable on headless builds; runtime selects browser mode instead.
func RunDesktop(DesktopConfig) error { return ErrDesktopUnsupported }
