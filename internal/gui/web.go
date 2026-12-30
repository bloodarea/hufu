//go:build !windows || nogui

// The headless build must not import Wails.
package gui

const Mode = "web"
