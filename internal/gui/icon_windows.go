//go:build windows && !nogui

// Windows GUI icon loader supplies the embedded application icons.
package gui

import _ "embed"

//go:embed assets/hufu-desktop.png
var desktopAppIcon []byte

//go:embed assets/hufu-desktop-tray.png
var desktopTrayIcon []byte
