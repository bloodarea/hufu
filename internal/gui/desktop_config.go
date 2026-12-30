// Desktop composition stays independent of Wails and all business implementations.
package gui

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"strings"
)

var ErrDesktopUnsupported = errors.New("desktop host is unavailable on this build; use --web")
var ErrDesktopConfig = errors.New("desktop requires a valid HTTPS Admin URL and shared assets")
var ErrDesktopProfileUnavailable = errors.New("desktop cannot create a private WebView2 browser profile")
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
	Context  context.Context
	AdminURL string
	AssetFS  fs.FS
	// ProfileFallbackDir is the selected service data directory. On Windows a
	// portable installation may be unable to create the default cache profile.
	// The fallback must create a verified, current-user-only profile there.
	ProfileFallbackDir string
	TrayState          func() TrayStatus
	OnQuit             func() error
	UpdateQuit         <-chan struct{}
	OnReady            func()
	// DesktopCapability mints an opaque, single-use native session grant.
	DesktopCapability func() string
	OnKillSwitch      func(enable bool) error
	SPKIFingerprint   string
	// Enroll, when set, runs a local CLI enrollment for an access code the page
	// supplies. It is injected by the desktop executable so this package never
	// decides which program to run; nil disables the feature entirely.
	Enroll func(code string) EnrollResult
	// ChooseCLI, when set, opens a file dialog and returns the validated path plus
	// a message when the choice failed. It exists so the operator can point the
	// desktop at a CLI installed somewhere other than beside this executable.
	ChooseCLI func() (path string, message string)
	// CLIPath, when set, reports the executable that enrollment will use, so the
	// console can show it instead of guessing.
	CLIPath func() string
	// Background keeps the window off the screen and out of the taskbar. It exists
	// for one reason: debugging and scripted driving must not steal focus or
	// rearrange the operator's desktop, so a debugging run creates its window
	// hidden and never shows it. Tray, IPC and the console itself still work;
	// only the visible surface is absent.
	Background bool
	// KEKRotationUpdates carries completed maintenance outcomes from the runtime.
	KEKRotationUpdates <-chan KEKRotationStatus
}

// KEKRotationStatus is a native UI notification with no key or path data.
type KEKRotationStatus struct {
	Code          string `json:"code"`
	Version       uint32 `json:"version"`
	RestartFailed bool   `json:"restart_failed"`
}

// EnrollResult is the outcome the console displays. ApprovalCode is the
// one-time code the server issued for this request; it exists only in the CLI's
// output because the database keeps just its HMAC, so the window must surface it
// for the operator to approve the device without opening a terminal.
type EnrollResult struct {
	OK           bool
	Message      string
	ApprovalCode string
}

// AccessCodeShape validates an enrollment code before any host action. It mirrors
// the wire format instead of duplicating the codec: rejecting anything else stops
// a page from smuggling extra arguments into the child process.
func AccessCodeShape(code string) bool {
	if len(code) < 12 || len(code) > 512 || !strings.HasPrefix(code, "HU1-") {
		return false
	}
	for _, r := range code {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'A' && r <= 'Z':
		case r == '-':
		default:
			return false
		}
	}
	return true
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
