// Host capabilities never grant Admin authority; all application operations use HTTPS APIs.
package gui

import "context"

// Host is C8: optional OS affordances shared by browser and desktop callers.
type Host interface {
	Mode() string
	OpenDataDir(context.Context) error
	Notify(context.Context, string) error
	Minimize(context.Context) error
}

// DesktopBridge is injected only when window.hufuDesktop has a native counterpart.
type DesktopBridge interface {
	OpenDataDir(context.Context) error
	Notify(context.Context, string) error
	Minimize(context.Context) error
}
type webHost struct{}

func NewWebHost() Host                               { return webHost{} }
func (webHost) Mode() string                         { return "web" }
func (webHost) OpenDataDir(context.Context) error    { return nil }
func (webHost) Notify(context.Context, string) error { return nil }
func (webHost) Minimize(context.Context) error       { return nil }

// desktopHost delegates optional OS actions. Missing bridge selects browser behavior.
type desktopHost struct{ bridge DesktopBridge }

func NewDesktopHost(bridge DesktopBridge) Host {
	if bridge == nil {
		return NewWebHost()
	}
	return desktopHost{bridge: bridge}
}
func (h desktopHost) Mode() string                             { return "desktop" }
func (h desktopHost) OpenDataDir(c context.Context) error      { return h.bridge.OpenDataDir(c) }
func (h desktopHost) Notify(c context.Context, s string) error { return h.bridge.Notify(c, s) }
func (h desktopHost) Minimize(c context.Context) error         { return h.bridge.Minimize(c) }

// BootPrefs contains only host capabilities; no credentials are injected into the page.
type BootPrefs struct {
	Web           bool `json:"web"`
	DesktopBridge bool `json:"desktopBridge"`
}

func Preferences(h Host) BootPrefs {
	if h == nil || h.Mode() != "desktop" {
		return BootPrefs{Web: true}
	}
	return BootPrefs{DesktopBridge: true}
}
