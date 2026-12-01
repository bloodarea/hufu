// Desktop composition stays independent of Wails and all business implementations.
package gui

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
)

var ErrDesktopUnsupported = errors.New("desktop host is unavailable on this build; use --web")
var ErrDesktopConfig = errors.New("desktop requires a valid HTTPS Admin URL and shared assets")
var ErrWebView2Missing = errors.New("Microsoft Edge WebView2 Runtime is missing; install it or use --web")
var ErrWebView2ProfileBusy = errors.New("WebView2 profile is held by another process; close the previous instance or use --web")

type TrayStatus int

const (
	Normal TrayStatus = iota
	PendingApproval
	KillSwitch
)

// DesktopConfig is assembled by runtime. Callbacks must be safe for concurrent use.
// OnKillSwitch requests navigation to the authenticated console only; it MUST NOT mutate state.
// The tray has no administrator session/step-up identity. The console performs the actual
// change via C9 after password recheck and durable audit. OnQuit drains active streams.
type DesktopConfig struct {
	Context         context.Context
	AdminURL        string
	AssetFS         fs.FS
	TrayState       func() TrayStatus
	OnQuit          func() error
	OnKillSwitch    func(enable bool) error
	SPKIFingerprint string
}

func (c DesktopConfig) validate() error {
	u, e := url.Parse(c.AdminURL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || c.AssetFS == nil {
		return ErrDesktopConfig
	}
	return nil
}
func (c DesktopConfig) origin() string {
	u, e := url.Parse(c.AdminURL)
	if e != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
func trustedDesktopSource(source, top, origin string) bool {
	parse := func(raw string) string {
		u, e := url.Parse(raw)
		if e != nil || u.User != nil || u.Scheme != "https" {
			return ""
		}
		return u.Scheme + "://" + u.Host
	}
	return origin != "" && parse(source) == origin && parse(top) == origin && source == top
}
