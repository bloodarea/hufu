//go:build windows && !nogui

// Windows tray integration renders status-only icons and routes kill-switch actions to the authenticated console; native callbacks must not mutate database state or bypass step-up authorization.
package gui

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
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
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			dx, dy := x-16, y-16
			if dx*dx+dy*dy <= 14*14 {
				img.SetNRGBA(x, y, c)
			}
		}
	}
	// White H makes the icon recognisable even when Windows recolours taskbar backgrounds.
	for y := 8; y < 24; y++ {
		for x := 9; x < 23; x++ {
			if x < 12 || x > 19 || (y >= 14 && y < 18) {
				img.SetNRGBA(x, y, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
			}
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}
func (s *desktopShell) installTray() {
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
			s.tray.SetTooltip("请手动打开控制台完成熔断操作")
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
