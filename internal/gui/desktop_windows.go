//go:build windows && !nogui

// The native host loads the shared HTTPS Admin origin with runtime-verified SPKI trust.
// No global certificate bypass is installed. Runtime owns all privileged callbacks and auditing.
package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"golang.org/x/sys/windows"
)

const Mode = "desktop"

// RunDesktop blocks on Wails' native event loop. Only native window affordances are bridged.
func RunDesktop(cfg DesktopConfig) error {
	DesktopStartupTrace("gui: validate configuration")
	if e := cfg.validate(); e != nil {
		return e
	}
	DesktopStartupTrace("gui: locate WebView2 profile")
	profile, e := desktopProfile(cfg.origin(), cfg.ProfileFallbackDir)
	if e != nil {
		return e
	}
	if e = prepareWebView2Profile(profile, desktopInstanceID(cfg.origin())); e != nil {
		return e
	}
	DesktopStartupTrace("gui: initialise COM")
	releaseThread, e := lockDesktopCOMThread()
	if e != nil {
		return e
	}
	defer releaseThread()
	return runDesktop(cfg, profile)
}

// lockDesktopCOMThread pins the Wails lifecycle to one STA thread. Wails' WebView2
// binding initializes COM during package startup, but desktop mode must not move
// application.New and Run onto a goroutine with a different, uninitialized thread.
func lockDesktopCOMThread() (func(), error) {
	runtime.LockOSThread()
	ole32 := windows.NewLazySystemDLL("ole32.dll")
	hresult, _, _ := ole32.NewProc("CoInitializeEx").Call(0, uintptr(windows.COINIT_APARTMENTTHREADED))
	if int32(hresult) < 0 {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("CoInitializeEx(COINIT_APARTMENTTHREADED) failed: HRESULT 0x%08X", uint32(hresult))
	}
	return func() {
		windows.CoUninitialize()
		runtime.UnlockOSThread()
	}, nil
}

type desktopShell struct {
	cfg      DesktopConfig
	app      *application.App
	window   *application.WebviewWindow
	tray     *application.SystemTray
	killItem *application.MenuItem
	status   atomic.Int32
	quitting atomic.Bool
	drained  atomic.Bool
	mu       sync.Mutex
	quitErr  error
	stop     chan struct{}
}

func runDesktop(cfg DesktopConfig, profile string) error {
	spki, err := desktopAdminSPKI(cfg.Context, cfg)
	if err != nil {
		return err
	}
	shell := &desktopShell{cfg: cfg, stop: make(chan struct{})}
	defer mainHwnd.Store(0)
	// The native C++ launcher already gates ordinary duplicate launches
	// before service startup. A second Wails named mutex is redundant and
	// Wails treats any CreateMutex failure as another instance, exiting
	// silently even on access errors. Keep it for standalone development.
	var instance *application.SingleInstanceOptions
	if !nativeTrayEnabled.Load() {
		instance = &application.SingleInstanceOptions{UniqueID: desktopInstanceID(cfg.origin()), OnSecondInstanceLaunch: func(application.SecondInstanceData) { shell.show() }}
	}
	DesktopStartupTrace("gui: create Wails application")
	app := application.New(application.Options{
		Name: "Hufu", Description: "Hufu 管理控制台", Icon: desktopAppIcon,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Assets: application.AssetOptions{Handler: http.FileServer(http.FS(cfg.AssetFS)), DisableLogging: true},
		Windows: application.WindowsOptions{
			WndClass: "HufuDesktopWindow", WndProcInterceptor: shell.wndProc,
			WebviewUserDataPath: profile, DisableQuitOnLastWindowClosed: true,
			// This keyed exception trusts only the live Admin public key, unlike
			// a global certificate-error bypass. Other keys retain normal PKI checks.
			AdditionalBrowserArgs: desktopBrowserArgs(spki),
		},
		SingleInstance: instance,
		RawMessageHandler: func(window application.Window, message string, info *application.OriginInfo) {
			if shell.window == nil || window.ID() != shell.window.ID() || info == nil || !trustedDesktopSource(info.Origin, info.TopOrigin, cfg.origin()) {
				return
			}
			if strings.HasPrefix(message, "hufu:external:") {
				openDesktopExternal(strings.TrimPrefix(message, "hufu:external:"), cfg.origin())
				return
			}
			if message == "hufu:cli:choose" {
				// The page asks the host to open a file dialog. The host validates the
				// selection and reports the result back; the page never supplies a path.
				go func() {
					if cfg.ChooseCLI == nil {
						return
					}
					path, notice := cfg.ChooseCLI()
					payload, err := json.Marshal(map[string]any{"path": path, "message": notice})
					if err != nil || shell.window == nil {
						return
					}
					shell.window.ExecJS("window.dispatchEvent(new CustomEvent('hufu:cli-path',{detail:" + string(payload) + "}))")
				}()
				return
			}
			if strings.HasPrefix(message, "hufu:enroll:") {
				// The page asks the host to run the sibling CLI with the code the
				// server itself produced. The payload is parsed and validated here;
				// the page cannot select a program or append flags.
				code := strings.TrimSpace(strings.TrimPrefix(message, "hufu:enroll:"))
				if cfg.Enroll == nil || !AccessCodeShape(code) {
					return
				}
				// Running the child blocks, so the wait happens off the UI thread and
				// the outcome is delivered with a page event once it settles.
				go func() {
					result := cfg.Enroll(code)
					payload, err := json.Marshal(map[string]any{"ok": result.OK, "message": result.Message, "approvalCode": result.ApprovalCode})
					if err != nil || shell.window == nil {
						return
					}
					script := "window.dispatchEvent(new CustomEvent('hufu:enroll-result',{detail:" + string(payload) + "}))"
					shell.window.ExecJS(script)
				}()
				return
			}
			switch message {
			case "hufu:window:minimise":
				window.Minimise()
			case "hufu:window:maximise":
				window.ToggleMaximise()
			case "hufu:window:close":
				shell.closeWindow()
			case "hufu:window:drag":
				window.HandleMessage("wails:drag")
			}
		},
		ShouldQuit: func() bool {
			if shell.drained.Load() {
				return true
			}
			shell.requestQuit()
			return false
		},
		OnShutdown: func() {
			shell.quitting.Store(true)
			nativeTrayShell.CompareAndSwap(shell, nil)
			if !shell.drained.Load() {
				_ = shell.drain()
			}
			close(shell.stop)
		},
		ErrorHandler: func(err error) {
			if nativeTrayShell.Load() == nil {
				DesktopStartupTrace("gui: Wails startup error: " + err.Error())
			}
			nativeNotice("Hufu 桌面启动失败", "无法创建 WebView2 窗口。请检查运行时与用户配置目录，或使用 --web 模式。", 0x10)
		},
	})
	shell.app = app
	DesktopStartupTrace("gui: Wails application created")
	if !webView2Check(app) {
		return ErrWebView2Missing
	}
	DesktopStartupTrace("gui: create main window")
	shell.window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name: "main", Title: "Hufu 管理控制台", URL: strings.TrimRight(cfg.AdminURL, "/") + "/?host=desktop",
		Width: 1180, Height: 800, MinWidth: 720, MinHeight: 500, Frameless: true,
		BackgroundColour: application.RGBA{Red: 246, Green: 247, Blue: 250, Alpha: 255},
		Windows: application.WindowsWindow{
			Theme: application.SystemDefault, PasswordAutosaveEnabled: false, GeneralAutofillEnabled: false,
			// A background (debugging) session must be invisible from the first frame:
			// creating then hiding would still flash a taskbar entry.
			HiddenOnTaskbar: cfg.Background,
		},
		DevToolsEnabled: false, DefaultContextMenuDisabled: true,
		// Created off-screen rather than Hidden: a hidden WebView2 produces no
		// composited frames, so screencast capture would return nothing and the
		// debugging tooling would be useless. Off-screen still renders, while the
		// operator sees no window appear and gets no taskbar entry.
		Hidden:          false,
		InitialPosition: backgroundPosition(cfg.Background),
		X:               backgroundX(cfg.Background),
		Y:               backgroundY(cfg.Background),
	})
	keepResizeFrame(shell.window)
	shell.window.OnWindowEvent(events.Windows.WebViewNavigationCompleted, func(*application.WindowEvent) {
		// External HTTPS pages do not load Wails' asset-server runtime.js. The native navigation
		// event can release ExecJS safely; the script independently checks the exact Admin origin.
		shell.window.HandleMessage("wails:runtime:ready")
		capability := ""
		if cfg.DesktopCapability != nil {
			capability = cfg.DesktopCapability()
		}
		shell.window.ExecJS(desktopBootstrap(cfg.origin(), capability))
		if cfg.OnReady != nil {
			cfg.OnReady()
		}
	})
	shell.window.RegisterHook(events.Common.WindowClosing, func(event *application.WindowEvent) {
		if !shell.drained.Load() {
			event.Cancel()
			shell.closeWindow()
		}
	})
	shell.installTray()
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		DesktopStartupTrace("gui: application started")
		shell.refreshTray()
		if nativeTrayEnabled.Load() {
			nativeTrayShell.Store(shell)
		}
		go shell.pollTray()
		if cfg.KEKRotationUpdates != nil {
			go shell.watchKEKRotation()
		}
		if cfg.UpdateQuit != nil {
			go func() {
				select {
				case <-cfg.UpdateQuit:
					shell.requestQuit()
				case <-shell.stop:
				}
			}()
		}
		if cfg.Context != nil {
			go func() {
				select {
				case <-cfg.Context.Done():
					shell.requestQuit()
				case <-shell.stop:
				}
			}()
		}
	})
	DesktopStartupTrace("gui: run event loop")
	e := app.Run()
	nativeTrayShell.CompareAndSwap(shell, nil)
	// Some Windows exit paths return while others terminate after OnShutdown. Drain is idempotent.
	if !shell.drained.Load() {
		_ = shell.drain()
	}
	// In the loose DLL host, Wails/WebView2 can hold the profile until
	// the process itself exits. Do not strand the host on a profile wait
	// after the service has drained. Next launch still checks the profile.
	if !nativeTrayEnabled.Load() && !awaitWebView2Profile(context.Background(), func() bool { return webView2Free(profile) }, 5*time.Second) {
		return errors.New("desktop closed; WebView2 profile is still releasing")
	}
	shell.mu.Lock()
	defer shell.mu.Unlock()
	if e != nil {
		return errors.New("desktop application stopped unexpectedly")
	}
	return shell.quitErr
}
func (s *desktopShell) watchKEKRotation() {
	origin, _ := json.Marshal(s.cfg.origin())
	for {
		select {
		case <-s.stop:
			return
		case status := <-s.cfg.KEKRotationUpdates:
			payload, err := json.Marshal(status)
			if err == nil {
				s.window.ExecJS("if (window.top === window && location.origin === " + string(origin) +
					") window.dispatchEvent(new CustomEvent('hufu:kek-rotation',{detail:" + string(payload) + "}))")
			}
		}
	}
}

// When Explorer will not accept the icon (e.g. a low-integrity
// process in an isolated workspace), closing must drain/exit rather
// than leave an unreachable service and occupied ports.
func shouldHideToTray(native, registered bool) bool { return !native || registered }

func (s *desktopShell) closeWindow() {
	if !shouldHideToTray(nativeTrayEnabled.Load(), nativeTrayRegistered.Load()) {
		s.requestQuit()
		return
	}
	if s.window != nil {
		s.window.Hide()
	}
}

func (s *desktopShell) show() {
	// A background session stays background: showing it here would undo the one
	// promise that mode makes.
	if s.window == nil || s.cfg.Background {
		return
	}
	s.window.Show()
	s.window.UnMinimise()
	s.window.Focus()
}
func (s *desktopShell) drain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drained.Load() {
		return s.quitErr
	}
	if s.cfg.OnQuit != nil {
		if e := s.cfg.OnQuit(); e != nil {
			s.quitErr = errors.New("runtime did not finish graceful shutdown")
			return s.quitErr
		}
	}
	s.quitErr = nil
	s.drained.Store(true)
	return nil
}
func (s *desktopShell) requestQuit() {
	if !s.quitting.CompareAndSwap(false, true) {
		return
	}
	go func() {
		if e := s.drain(); e != nil {
			s.quitting.Store(false)
			nativeNotice("Hufu 暂未退出", "活跃连接尚未完成排空。服务继续运行，请稍后重试退出。", 0x10)
			return
		}
		s.app.Quit()
	}()
}

// desktopBrowserArgs builds the WebView2 command line. It always installs the
// keyed SPKI exception; the remote-debugging port is opt-in through
// HUFU_DESKTOP_DEBUG_PORT so automated verification can observe the console
// without weakening TLS behaviour for normal users.
func desktopBrowserArgs(spki string) []string {
	args := []string{"--ignore-certificate-errors-spki-list=" + spki}
	if port := os.Getenv("HUFU_DESKTOP_DEBUG_PORT"); port != "" {
		if value, err := strconv.Atoi(port); err == nil && value > 0 && value <= 65535 {
			args = append(args, "--remote-debugging-port="+port)
		}
	}
	return args
}

// A background (debugging) session is created off-screen rather than hidden.
// A hidden WebView2 produces no composited frames, so screencast capture would
// return nothing and the debugging tooling would be blind; parking the window far
// outside every screen keeps rendering alive while the operator sees nothing
// appear and gets no taskbar entry.
func backgroundPosition(background bool) application.WindowStartPosition {
	if background {
		return application.WindowXY
	}
	return application.WindowCentered
}

func backgroundX(background bool) int {
	if background {
		return -32000
	}
	return 0
}

func backgroundY(background bool) int {
	if background {
		return -32000
	}
	return 0
}
