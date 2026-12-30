// Desktop grants bind passwordless session issuance to the native host, not
// merely a reachable loopback listener. Only an in-process caller can mint one.
package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"
)

const desktopGrantLifetime = 2 * time.Minute

type DesktopGrant struct {
	mu      sync.Mutex
	digest  [sha256.Size]byte
	expires time.Time
}

// Issue replaces any outstanding grant. Only the digest is retained.
func (g *DesktopGrant) Issue(now time.Time) string {
	value, err := randomValue()
	if err != nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.digest = sha256.Sum256([]byte(value))
	g.expires = now.Add(desktopGrantLifetime)
	return value
}

// Consume accepts a valid grant exactly once, including concurrent callers.
func (g *DesktopGrant) Consume(value string, now time.Time) bool {
	if g == nil || !validRandom(value) {
		return false
	}
	digest := sha256.Sum256([]byte(value))
	g.mu.Lock()
	defer g.mu.Unlock()
	if !now.Before(g.expires) || subtle.ConstantTimeCompare(digest[:], g.digest[:]) != 1 {
		return false
	}
	g.digest = [sha256.Size]byte{}
	g.expires = time.Time{}
	return true
}
