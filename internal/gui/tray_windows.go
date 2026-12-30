//go:build windows && !nogui

// Windows tray integration renders status-only icons and routes kill-switch actions to the authenticated console; native callbacks must not mutate database state or bypass step-up authorization.
package gui

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func trayIcon(status TrayStatus) []byte {
	c := color.NRGBA{R: 39, G: 169, B: 111, A: 255}
	switch status {
	case PendingApproval:
		c = color.NRGBA{R: 230, G: 167, B: 35, A: 255}
	case KillSwitch:
		c = color.NRGBA{R: 220, G: 65, B: 70, A: 255}
	}
	img := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	if brand, err := png.Decode(bytes.NewReader(desktopTrayIcon)); err == nil {
		draw.Draw(img, img.Bounds(), brand, image.Point{}, draw.Src)
	}
	// The branded icon stays visible; the corner dot preserves status contrast.
	for y := 20; y < 32; y++ {
		for x := 20; x < 32; x++ {
			dx, dy := x-26, y-26
			d := dx*dx + dy*dy
			if d <= 25 {
				img.SetNRGBA(x, y, color.NRGBA{R: 28, G: 36, B: 38, A: 255})
			}
			if d <= 12 {
				img.SetNRGBA(x, y, c)
			}
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

// The C++ directory-release host owns the Win32 notification icon. The
// standalone development build continues to use Wails' tray.
var nativeTrayEnabled atomic.Bool
var nativeTrayRegistered atomic.Bool
var nativeTrayShell atomic.Pointer[desktopShell]

// DesktopStartupTrace records only native startup milestones. No credential
// or application data is included. The launcher owns the same diagnostic file.
func DesktopStartupTrace(stage string) {
	if !nativeTrayEnabled.Load() {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	path := filepath.Join(filepath.Dir(exe), "data", "startup.log")
	info, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return
	}
	if err == nil && !info.Mode().IsRegular() {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	stage = strings.NewReplacer("\r", " ", "\n", " ").Replace(stage)
	if len(stage) > 400 {
		stage = stage[:400]
	}
	_, _ = fmt.Fprintf(f, "%s PID=%d %s\n", time.Now().Format(time.RFC3339), os.Getpid(), stage)
}

// NativeTrayAction is called only through the in-process DLL ABI. It does not
// grant administrator authority: the emergency action only navigates to the
// authenticated console. Return -1 until the desktop event loop is ready.
func NativeTrayAction(action int) int {
	if action == -1 {
		nativeTrayEnabled.Store(true)
		return 0
	}
	// The C++ host reports actual Explorer registration, not just HWND
	// creation. Never hide the only window when the system rejected its icon.
	if action == 5 || action == 6 {
		nativeTrayRegistered.Store(action == 5)
		return 0
	}
	s := nativeTrayShell.Load()
	if s == nil || s.quitting.Load() {
		return -1
	}
	if action == 0 {
		status := int(s.status.Load())
		if s.cfg.SPKIFingerprint != "" {
			status |= 4
		}
		if s.cfg.OnKillSwitch != nil && s.cfg.TrayState != nil {
			status |= 8
		}
		return status
	}
	switch action {
	case 1:
		application.InvokeAsync(s.show)
	case 2:
		s.requestQuit()
	case 3:
		application.InvokeAsync(func() {
			if s.cfg.SPKIFingerprint != "" {
				s.app.Clipboard.SetText(s.cfg.SPKIFingerprint)
			}
		})
	case 4:
		application.InvokeAsync(s.toggleKillSwitch)
	default:
		return -1
	}
	return 0
}

func (s *desktopShell) installTray() {
	if nativeTrayEnabled.Load() {
		return
	}

	s.tray = s.app.SystemTray.New()
	s.tray.SetIcon(trayIcon(Normal))
	s.tray.SetTooltip("Hufu · 正常")
	menu := application.NewMenu()
	menu.Add("打开控制台").OnClick(func(*application.Context) { s.show() })
	menu.Add("复制 SPKI 指纹").SetEnabled(s.cfg.SPKIFingerprint != "").OnClick(func(*application.Context) {
		if s.cfg.SPKIFingerprint != "" {
			s.app.Clipboard.SetText(s.cfg.SPKIFingerprint)
		}
	})
	menu.AddSeparator()
	s.killItem = menu.Add("触发全局熔断").SetEnabled(s.cfg.OnKillSwitch != nil && s.cfg.TrayState != nil).OnClick(func(*application.Context) { s.toggleKillSwitch() })
	menu.AddSeparator()
	menu.Add("退出（优雅排空活跃流）").OnClick(func(*application.Context) { s.requestQuit() })
	s.tray.SetMenu(menu)
	s.tray.OnClick(s.show)
	s.tray.OnRightClick(func() { s.refreshTray(); s.tray.OpenMenu() })
}
func (s *desktopShell) refreshTray() {
	status := Normal
	if s.cfg.TrayState != nil {
		status = s.cfg.TrayState()
	}
	if status < Normal || status > KillSwitch {
		status = PendingApproval
	}
	s.status.Store(int32(status))
	if s.tray == nil {
		return
	}
	s.tray.SetIcon(trayIcon(status))
	labels := map[TrayStatus]string{Normal: "Hufu · 正常", PendingApproval: "Hufu · 有待审批设备", KillSwitch: "Hufu · 全局熔断中"}
	s.tray.SetTooltip(labels[status])
	if status == KillSwitch {
		s.killItem.SetLabel("解除全局熔断")
	} else {
		s.killItem.SetLabel("触发全局熔断")
	}
}
func (s *desktopShell) pollTray() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			application.InvokeAsync(func() {
				if !s.quitting.Load() {
					s.refreshTray()
				}
			})
		}
	}
}
func (s *desktopShell) toggleKillSwitch() {
	if s.cfg.OnKillSwitch == nil || s.cfg.TrayState == nil {
		return
	}
	enable := s.cfg.TrayState() != KillSwitch
	// Navigation intent only: no native callback may alter kill_switch or grant step-up.
	go func() {
		if e := s.cfg.OnKillSwitch(enable); e != nil {
			if s.tray != nil {
				s.tray.SetTooltip("请手动打开控制台完成熔断操作")
			}
			nativeNotice("Hufu 熔断操作", "请手动打开控制台完成熔断操作。登录并完成密码复核后才能变更状态。", 0x30)
			return
		}
		application.InvokeAsync(func() {
			target := "off"
			if enable {
				target = "on"
			}
			s.window.SetURL(strings.TrimRight(s.cfg.AdminURL, "/") + "/?host=desktop&action=kill-switch&target=" + target)
			s.show()
		})
	}()
}
