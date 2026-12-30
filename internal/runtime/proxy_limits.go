// Runtime admission is shared by every proxy stream, including upstream
// credential acquisition, which precedes the request-local proxy handler.
package runtime

import (
	"net/http"
	"sync"
)

const (
	runtimeProxyDeviceLimit = 16
	runtimeProxyTotalLimit  = 256
)

type proxyAdmissionLimiter struct {
	mu      sync.Mutex
	devices map[string]int
	total   int
}

// tryAcquire returns an idempotent release. Device keys come only from
// authenticated sessions; entries are removed when their last stream ends.
func (l *proxyAdmissionLimiter) tryAcquire(device string) (func(), int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.devices[device] >= runtimeProxyDeviceLimit {
		return nil, http.StatusTooManyRequests
	}
	if l.total >= runtimeProxyTotalLimit {
		return nil, http.StatusServiceUnavailable
	}
	if l.devices == nil {
		l.devices = make(map[string]int)
	}
	l.devices[device]++
	l.total++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.total--
		l.devices[device]--
		if l.devices[device] == 0 {
			delete(l.devices, device)
		}
	}), 0
}
