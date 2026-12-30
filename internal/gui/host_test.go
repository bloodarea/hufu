// Host tests verify browser fallback and optional desktop bridge delegation; a missing bridge must remain a safe no-op and never grant native capabilities to web mode.
package gui

import (
	"context"
	"errors"
	"testing"
)

type fakeBridge struct {
	calls int
	err   error
}

func (b *fakeBridge) OpenDataDir(context.Context) error    { b.calls++; return b.err }
func (b *fakeBridge) Notify(context.Context, string) error { b.calls++; return b.err }
func (b *fakeBridge) Minimize(context.Context) error       { b.calls++; return b.err }
func TestWebHostMissingDesktopBridgeGracefullyDegrades(t *testing.T) {
	for _, h := range []Host{NewWebHost(), NewDesktopHost(nil)} {
		if h.Mode() != "web" || !Preferences(h).Web || Preferences(h).DesktopBridge {
			t.Fatal("browser capabilities required")
		}
		if e := h.OpenDataDir(t.Context()); e != nil {
			t.Fatal(e)
		}
		if e := h.Notify(t.Context(), "message"); e != nil {
			t.Fatal(e)
		}
		if e := h.Minimize(t.Context()); e != nil {
			t.Fatal(e)
		}
	}
	if !Preferences(nil).Web {
		t.Fatal("nil host must select browser mode")
	}
}
func TestDesktopHostDelegatesOptionalCapabilities(t *testing.T) {
	b := &fakeBridge{}
	h := NewDesktopHost(b)
	if h.Mode() != "desktop" || Preferences(h).Web || !Preferences(h).DesktopBridge {
		t.Fatal("desktop capabilities required")
	}
	_ = h.OpenDataDir(t.Context())
	_ = h.Notify(t.Context(), "message")
	_ = h.Minimize(t.Context())
	if b.calls != 3 {
		t.Fatalf("calls=%d", b.calls)
	}
	b.err = errors.New("bridge unavailable")
	if h.Minimize(t.Context()) == nil {
		t.Fatal("bridge errors must propagate")
	}
}
