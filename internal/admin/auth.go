// Authentication secrets stay behind injected storage/decryption interfaces. Never log records.
package admin

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrTOTPRequired       = errors.New("second factor required")
	ErrLocked             = errors.New("account temporarily locked")
	ErrPasskeyNotEnabled  = errors.New("passkey authentication is not enabled")
	ErrUnavailable        = errors.New("admin authentication unavailable")
)

type Clock interface{ Now() time.Time }
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }

type AdminRecord struct {
	Username              string    `json:"username"`
	PasswordOnly          bool      `json:"-"` // Explicit persisted opt-out; zero value requires TOTP.
	PasswordHash          string    `json:"-"`
	TOTPSecretCiphertext  []byte    `json:"-"`
	TOTPNonce             []byte    `json:"-"`
	TOTPkekVersion        int64     `json:"-"`
	PasskeyCredentialJSON []byte    `json:"-"`
	LockedUntil           time.Time `json:"-"`
}

// AdminStore adapters must persist LockedUntil and must not shorten an active lock.
// SaveLockedUntil with zero clears a lock after successful authentication.
type AdminStore interface {
	LoadAdmin(context.Context, string) (AdminRecord, error)
	SaveLockedUntil(context.Context, string, time.Time) error
}
type TOTPVerifier interface {
	VerifyTOTP(context.Context, AdminRecord, string, time.Time) error
}
type TOTPDecryptor interface {
	DecryptTOTP(context.Context, AdminRecord) ([]byte, error)
}
type EncryptedTOTPVerifier struct{ Decryptor TOTPDecryptor }

func (v EncryptedTOTPVerifier) VerifyTOTP(ctx context.Context, r AdminRecord, code string, now time.Time) error {
	if v.Decryptor == nil || len(r.TOTPSecretCiphertext) == 0 {
		return ErrUnavailable
	}
	secret, err := v.Decryptor.DecryptTOTP(ctx, r)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(secret)
	valid, err := totp.ValidateCustom(code, string(secret), now, totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil || !valid {
		return ErrInvalidCredentials
	}
	return nil
}

type failure struct {
	Count int
	Until time.Time
	Seen  time.Time
}
type Authenticator struct {
	Store            AdminStore
	Passwords        PasswordVerifier
	TOTP             TOTPVerifier
	Clock            Clock
	FailureThreshold int
	BaseLock         time.Duration
	MaxLock          time.Duration
	mu               sync.Mutex
	failures         map[string]failure
}

func (a *Authenticator) now() time.Time {
	if a.Clock == nil {
		return time.Now()
	}
	return a.Clock.Now()
}
func (a *Authenticator) settings() (int, time.Duration, time.Duration) {
	n, b, m := a.FailureThreshold, a.BaseLock, a.MaxLock
	if n <= 0 {
		n = 3
	}
	if b <= 0 {
		b = time.Second
	}
	if m <= 0 {
		m = 30 * time.Minute
	}
	if b > m {
		b = m
	}
	return n, b, m
}

// ClientIP uses only RemoteAddr; X-Forwarded-For is untrusted on the isolated listener.
func ClientIP(addr string) string {
	h, _, e := net.SplitHostPort(addr)
	if e != nil {
		h = addr
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return "unknown"
	}
	return ip.String()
}
func (a *Authenticator) recordFailure(ctx context.Context, user, ip string, exists bool, now time.Time) error {
	key := ip + "\x00" + user
	if a.failures == nil {
		a.failures = map[string]failure{}
	}
	if len(a.failures) >= 4096 {
		for k, f := range a.failures {
			if now.Sub(f.Seen) > time.Hour {
				delete(a.failures, k)
			}
		}
		if len(a.failures) >= 4096 {
			return ErrUnavailable
		}
	}
	f := a.failures[key]
	f.Count++
	f.Seen = now
	n, base, max := a.settings()
	if f.Count >= n {
		d := base
		for i := n; i < f.Count && d < max; i++ {
			if d > max/2 {
				d = max
				break
			}
			d *= 2
		}
		if d > max {
			d = max
		}
		f.Until = now.Add(d)
	}
	a.failures[key] = f
	if exists && !f.Until.IsZero() {
		if err := a.Store.SaveLockedUntil(ctx, user, f.Until); err != nil {
			return ErrUnavailable
		}
	}
	return ErrInvalidCredentials
}

// Authenticate always verifies the password and also verifies TOTP unless the account explicitly opted out.
func (a *Authenticator) Authenticate(ctx context.Context, user string, password []byte, code, ip string) error {
	if a.Store == nil || a.Passwords == nil || a.TOTP == nil {
		return ErrUnavailable
	}
	user = strings.TrimSpace(user)
	if user == "" || len(user) > 128 || len(password) > 4096 || len(code) > 16 {
		return ErrInvalidCredentials
	}
	ip = ClientIP(ip)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	key := ip + "\x00" + user
	if f := a.failures[key]; f.Until.After(now) {
		return ErrLocked
	}
	rec, err := a.Store.LoadAdmin(ctx, user)
	if err != nil {
		return a.recordFailure(ctx, user, ip, false, now)
	}
	if rec.LockedUntil.After(now) {
		return ErrLocked
	}
	if a.Passwords.VerifyPassword(ctx, rec.PasswordHash, password) != nil {
		return a.recordFailure(ctx, user, ip, true, now)
	}
	if !rec.PasswordOnly {
		// Reveal the second step only after a correct password; issuing a
		// challenge does not issue a session or clear any failed attempts.
		if code == "" {
			return ErrTOTPRequired
		}
		if a.TOTP.VerifyTOTP(ctx, rec, code, now) != nil {
			return a.recordFailure(ctx, user, ip, true, now)
		}
	}
	if err := a.Store.SaveLockedUntil(ctx, user, time.Time{}); err != nil {
		return ErrUnavailable
	}
	delete(a.failures, key)
	return nil
}

// RecheckPassword only grants step-up for the already authenticated account.
func (a *Authenticator) RecheckPassword(ctx context.Context, user string, password []byte, remoteAddr string) error {
	if a.Store == nil || a.Passwords == nil {
		return ErrUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	ip := ClientIP(remoteAddr)
	if f := a.failures[ip+"\x00"+user]; f.Until.After(now) {
		return ErrLocked
	}
	rec, e := a.Store.LoadAdmin(ctx, user)
	if e != nil {
		return ErrInvalidCredentials
	}
	if rec.LockedUntil.After(now) {
		return ErrLocked
	}
	if a.Passwords.VerifyPassword(ctx, rec.PasswordHash, password) != nil {
		return a.recordFailure(ctx, user, ip, true, now)
	}
	return nil
}

// CheckLocked and FailLogin allow optional authentication ceremonies to share lockout state.
func (a *Authenticator) CheckLocked(ctx context.Context, user, remoteAddr string) error {
	if a.Store == nil {
		return ErrUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.failures[ClientIP(remoteAddr)+"\x00"+user].Until.After(now) {
		return ErrLocked
	}
	rec, e := a.Store.LoadAdmin(ctx, user)
	if e != nil {
		return ErrInvalidCredentials
	}
	if rec.LockedUntil.After(now) {
		return ErrLocked
	}
	return nil
}
func (a *Authenticator) FailLogin(ctx context.Context, user, remoteAddr string) error {
	if a.Store == nil {
		return ErrUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, e := a.Store.LoadAdmin(ctx, user)
	return a.recordFailure(ctx, user, ClientIP(remoteAddr), e == nil, a.now())
}

// VerifyTOTPChange verifies possession of the authenticator during a password-
// rechecked settings request, sharing the login attempt limit.
func (a *Authenticator) VerifyTOTPChange(ctx context.Context, user, code, addr string) error {
	if a.Store == nil || a.TOTP == nil {
		return ErrUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now, ip := a.now(), ClientIP(addr)
	rec, err := a.Store.LoadAdmin(ctx, user)
	if err != nil {
		return ErrUnavailable
	}
	if rec.LockedUntil.After(now) || a.failures[ip+"\x00"+user].Until.After(now) {
		return ErrLocked
	}
	err = a.TOTP.VerifyTOTP(ctx, rec, code, now)
	if errors.Is(err, ErrInvalidCredentials) {
		return a.recordFailure(ctx, user, ip, true, now)
	}
	return err
}
