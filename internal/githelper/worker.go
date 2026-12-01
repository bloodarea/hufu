// 注意事项：上游失败绝不能假报 revoked；保留密文句柄与重试状态供重启补偿。
package githelper

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/provider/githubapp"
	"github.com/bloodarea/hufu/internal/secret"
)

type WorkerOptions struct {
	Store          CredentialStore
	Keys           secret.KeyProvider
	Providers      ProviderSource
	Now            func() time.Time
	PollInterval   time.Duration
	AttemptTimeout time.Duration
	BaseBackoff    time.Duration
	MaxBackoff     time.Duration
	BatchSize      int
}
type Worker struct {
	options WorkerOptions
	wake    chan struct{}
	mu      sync.Mutex
}

func NewWorker(opts WorkerOptions) (*Worker, error) {
	if opts.Store == nil || opts.Keys == nil || opts.Providers == nil {
		return nil, ErrInvalidRequest
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = time.Second
	}
	if opts.AttemptTimeout <= 0 {
		opts.AttemptTimeout = 10 * time.Second
	}
	if opts.BaseBackoff <= 0 {
		opts.BaseBackoff = time.Second
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = 5 * time.Minute
	}
	if opts.BaseBackoff > opts.MaxBackoff {
		opts.BaseBackoff = opts.MaxBackoff
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 100
	}
	return &Worker{options: opts, wake: make(chan struct{}, 1)}, nil
}

// Wake matches credentials.Revoker structurally. Durable queueing happens before
// the in-memory wake signal, so process loss never loses a revoke request.
func (w *Worker) Wake(ctx context.Context, deviceID string) error {
	if w == nil {
		return ErrUnavailable
	}
	if deviceID != "" {
		if err := w.options.Store.QueueDevice(ctx, deviceID, w.options.Now()); err != nil {
			return err
		}
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
	return nil
}

// Run performs immediate startup reconciliation before waiting for timer/wakes.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil {
		return ErrUnavailable
	}
	ticker := time.NewTicker(w.options.PollInterval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.RunOnce(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		case <-w.wake:
		}
	}
}

// RunOnce serializes scans in this Worker; instantiate one active worker per DB.
// Provider failures are durable outcomes, while persistence failures are errors.
func (w *Worker) RunOnce(ctx context.Context) error {
	if w == nil {
		return ErrUnavailable
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.options.Now().UTC()
	records, err := w.options.Store.Due(ctx, now, w.options.BatchSize)
	if err != nil {
		return ErrStore
	}
	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.revoke(ctx, record, now); err != nil {
			return err
		}
	}
	return nil
}
func (w *Worker) revoke(ctx context.Context, r Record, now time.Time) error {
	next := Outcome{Status: "revoke_pending", RetryCount: r.RetryCount + 1, NextRetryAt: now.Add(w.backoff(r.RetryCount)), Reason: "HANDLE_DECRYPTION_FAILED"}
	aad, err := aadFor(r)
	if err != nil {
		return w.options.Store.Finish(ctx, r, next)
	}
	plain, err := secret.Decrypt(ctx, w.options.Keys, aad, r.Envelope)
	if err != nil {
		return w.options.Store.Finish(ctx, r, next)
	}
	defer clear(plain)
	var handle secretHandle
	if json.Unmarshal(plain, &handle) != nil || !validToken(handle.Token) {
		return w.options.Store.Finish(ctx, r, next)
	}
	// Only true upstream expiry permits an expired terminal state. The SQL local
	// deadline merely triggers active revocation; it never proves GitHub expiry.
	if !handle.UpstreamExpiresAt.IsZero() && !handle.UpstreamExpiresAt.After(now) {
		return w.options.Store.Finish(ctx, r, Outcome{Status: "expired", RetryCount: r.RetryCount})
	}
	provider, err := w.options.Providers.Provider(ctx, r.ProviderID)
	if err != nil || provider.API == nil {
		next.Reason = "PROVIDER_UNAVAILABLE"
		return w.options.Store.Finish(ctx, r, next)
	}
	attempt, cancel := context.WithTimeout(ctx, w.options.AttemptTimeout)
	result, err := provider.API.RevokeInstallationToken(attempt, handle.Token)
	cancel()
	if err == nil && result == githubapp.RevokeSucceeded {
		return w.options.Store.Finish(ctx, r, Outcome{Status: "revoked", RetryCount: r.RetryCount, RevokedAt: now})
	}
	next.Reason = "REVOKE_RETRYABLE"
	var apiErr *githubapp.APIError
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &apiErr) && apiErr.Timeout) {
		next.Reason = "UPSTREAM_TIMEOUT"
	} else if result == githubapp.RevokePermanentFailure {
		next.Reason = "REVOKE_PERMANENT"
	}
	// Permanent upstream failures remain pending for inspection/retry until the
	// authentic expiry. Never claim successful revocation after an HTTP failure.
	return w.options.Store.Finish(ctx, r, next)
}
func (w *Worker) backoff(retry int) time.Duration {
	delay := w.options.BaseBackoff
	for i := 0; i < retry && delay < w.options.MaxBackoff; i++ {
		if delay > w.options.MaxBackoff/2 {
			return w.options.MaxBackoff
		}
		delay *= 2
	}
	return min(delay, w.options.MaxBackoff)
}
