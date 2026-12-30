// First-run credential recovery stays local, temporary, and separate from write step-up.
package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFirstRunCredentialRecoveryWindow(t *testing.T) {
	now := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}
	local := httptest.NewRequest(http.MethodGet, "https://127.0.0.1:8443", nil)
	other := httptest.NewRequest(http.MethodGet, "https://example.test", nil)
	s := Security{Clock: clk, FirstRunLocal: func(r *http.Request) bool { return r == local }}
	fresh := Session{InitialCredentialsUntil: now.Add(15 * time.Minute)}
	if !s.canRevealInitialCredentials(local, fresh) || RecentPassword(fresh, now) {
		t.Fatal("fresh local recovery should not grant password step-up")
	}
	if s.canRevealInitialCredentials(other, fresh) || s.canRevealInitialCredentials(local, Session{}) {
		t.Fatal("recovery should not be available on another connection or normal session")
	}
	clk.t = fresh.InitialCredentialsUntil
	if s.canRevealInitialCredentials(local, fresh) {
		t.Fatal("the recovery window must close at expiry")
	}
}
