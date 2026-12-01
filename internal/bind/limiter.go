// This limiter tracks per-IP and per-device-fingerprint binding attempts with bounded buckets and lockout windows; all mutations stay mutex-protected and bucket growth must remain capped.
package bind

import (
	"sync"
	"time"
)

type bucket struct {
	count      int
	windowEnds time.Time
	lockedTill time.Time
}

type limiter struct {
	mu         sync.Mutex
	buckets    map[string]bucket
	max        int
	window     time.Duration
	lockFor    time.Duration
	now        func() time.Time
	maxBuckets int
}

func newLimiter(max int, window, lockFor time.Duration, now func() time.Time) *limiter {
	return &limiter{buckets: make(map[string]bucket), max: max, window: window, lockFor: lockFor, now: now, maxBuckets: 10000}
}

func limitKeys(ip, fingerprint string) []string {
	keys := make([]string, 0, 2)
	if ip != "" {
		keys = append(keys, "ip:"+ip)
	}
	if fingerprint != "" {
		keys = append(keys, "fp:"+fingerprint)
	}
	return keys
}

func (l *limiter) blocked(ip, fingerprint string) bool {
	now := l.now().UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	for _, key := range limitKeys(ip, fingerprint) {
		if entry, ok := l.buckets[key]; ok && now.Before(entry.lockedTill) {
			return true
		}
	}
	return false
}

// failure records a failed bind or code attempt and reports whether either
// source identity is now locked out.
func (l *limiter) failure(ip, fingerprint string) bool {
	now := l.now().UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)
	blocked := false
	for _, key := range limitKeys(ip, fingerprint) {
		entry, ok := l.buckets[key]
		if !ok {
			if len(l.buckets) >= l.maxBuckets {
				blocked = true
				continue
			}
			entry = bucket{windowEnds: now.Add(l.window)}
		}
		if !now.Before(entry.windowEnds) && !now.Before(entry.lockedTill) {
			entry = bucket{windowEnds: now.Add(l.window)}
		}
		entry.count++
		if entry.count >= l.max {
			entry.lockedTill = now.Add(l.lockFor)
			blocked = true
		}
		l.buckets[key] = entry
	}
	return blocked
}

func (l *limiter) success(ip, fingerprint string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, key := range limitKeys(ip, fingerprint) {
		delete(l.buckets, key)
	}
}

func (l *limiter) pruneLocked(now time.Time) {
	for key, entry := range l.buckets {
		if !now.Before(entry.windowEnds) && !now.Before(entry.lockedTill) {
			delete(l.buckets, key)
		}
	}
}
