// Proxy limit tests cover shared admission caps and per-decision auditing.
package runtime

import (
	"github.com/bloodarea/hufu/internal/authz"
	"net/http"
	"strconv"
	"sync"
	"testing"
)

func TestProxyAdmissionSharesCapAcrossStreamsAndDevices(t *testing.T) {
	var l proxyAdmissionLimiter
	var active []func()
	for i := range runtimeProxyTotalLimit / runtimeProxyDeviceLimit {
		id := strconv.Itoa(i)
		for range runtimeProxyDeviceLimit {
			release, status := l.tryAcquire(id)
			if status != 0 {
				t.Fatalf("capacity should be available: %d", status)
			}
			active = append(active, release)
		}
		if _, status := l.tryAcquire(id); status != http.StatusTooManyRequests {
			t.Fatalf("expected each device to have a shared cap, got %d", status)
		}
	}
	if _, status := l.tryAcquire("next"); status != http.StatusServiceUnavailable {
		t.Fatalf("expected total capacity bound, got %d", status)
	}
	active[0]()
	active[0]() // repeated cleanup does not create capacity or negative counts.
	finish, status := l.tryAcquire("next")
	if status != 0 {
		t.Fatalf("released capacity was not reused: %d", status)
	}
	var wg sync.WaitGroup
	for _, end := range append(active, finish) {
		wg.Go(end)
	}
	wg.Wait()
	if l.total != 0 || len(l.devices) != 0 {
		t.Fatal("admitted streams left tracking state after release")
	}
}

func TestConcurrentProxyAuthorizationPersistsEveryDecision(t *testing.T) {
	const n = 32
	r := verificationRuntime(t, false)
	credentialTestDevice(t, r)
	credentialTestProvider(t, r, "race-free", "registry", "https://packages.invalid", `{"driver":"npm"}`)
	credentialTestPolicy(t, r, "race-free", "perf-package", `["npm:install"]`, "proxy")
	ready := make(chan struct{})
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			<-ready
			decision, err := r.Authorize(t.Context(), authz.Request{
				DeviceID: "credential-device", ProviderID: "race-free", RawPath: "/perf-package", Method: http.MethodGet,
			})
			if err != nil || !decision.Allowed {
				t.Errorf("legitimate request not authorized: reason=%s err=%v", decision.Reason, err)
			}
		})
	}
	close(ready)
	wg.Wait()
	var persisted int
	err := r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE provider_id='race-free' AND decision='ALLOW'`).Scan(&persisted)
	if err != nil || persisted != n {
		t.Fatalf("audited %d decisions, want %d: %v", persisted, n, err)
	}
}
