//go:build windows && !nogui && hufu_desktop_release

// Packaged desktop errors must remain useful without displaying underlying values.
package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/gui"
	"github.com/bloodarea/hufu/internal/runtime"
	"golang.org/x/sys/windows"
)

func TestDesktopLaunchErrorMessage(t *testing.T) {
	const detail = "internal diagnostic detail"
	for _, tc := range []struct {
		name, messageContains string
		err                   error
	}{
		{name: "port in use", err: windows.WSAEADDRINUSE, messageContains: "端口已被占用"},
		{name: "key unavailable", err: runtime.ErrKEKAuthorityUnavailable, messageContains: "请保留现有密钥文件"},
		{name: "general failure", messageContains: "检查数据目录"},
		{name: "runtime missing", err: gui.ErrWebView2Missing},
		{name: "profile busy", err: gui.ErrWebView2ProfileBusy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := desktopLaunchErrorMessage(errors.Join(tc.err, errors.New(detail)))
			if tc.messageContains == "" && message != "" {
				t.Fatal("WebView2 errors already have a native dialog")
			}
			if !strings.Contains(message, tc.messageContains) || strings.Contains(message, detail) {
				t.Fatal("unexpected or unredacted desktop diagnostic")
			}
		})
	}
}

func TestDesktopServeLaunch(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"bare", nil, true},
		{"explicit serve", []string{"serve"}, true},
		{"trial shortcut", []string{"serve", "--data-dir", "C:/trial", "--admin-listen", "127.0.0.1:28443"}, true},
		{"implicit serve flags", []string{"--data-dir", "C:/trial"}, true},
		{"web", []string{"serve", "--web"}, false},
		{"web true", []string{"serve", "--web=true"}, false},
		{"web disabled", []string{"serve", "--web=false"}, true},
		{"admin", []string{"admin", "device", "list"}, false},
		{"help", []string{"serve", "--help"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := desktopServeLaunch(tc.args); got != tc.want {
				t.Fatalf("desktopServeLaunch(%v) = %v; want %v", tc.args, got, tc.want)
			}
		})
	}
}
