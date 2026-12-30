// 注意事项：撤销测试注入时钟与失败上游；重启必须读取持久化密文，不能依赖内存队列。
package githelper

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/provider/githubapp"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

func TestAcceptance4_RevokeTimeoutBackoffAndRestartCompensation(t *testing.T) {
	env := newEnv(t, nil)
	issued, err := env.issuer.Issue(context.Background(), "device-1", query())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	var calls atomic.Int32
	env.api.(*fakeAPI).revoke = func(ctx context.Context, _ string) (githubapp.RevokeResult, error) {
		if calls.Add(1) == 1 {
			<-ctx.Done()
			return githubapp.RevokeRetryableFailure, &githubapp.APIError{Retryable: true, Timeout: true}
		}
		return githubapp.RevokeSucceeded, nil
	}
	clock := func() time.Time { return now }
	worker, err := NewWorker(WorkerOptions{Store: NewSQLStore(env.db), Keys: env.keys, Providers: env.source, Now: clock, AttemptTimeout: 20 * time.Millisecond, BaseBackoff: 2 * time.Second, MaxBackoff: 8 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the device transaction committing followed by process loss BEFORE
	// the in-memory Wake; the startup scanner must recover this active row.
	if _, err := env.db.Exec(`UPDATE devices SET status='revoked' WHERE id='device-1'`); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var status, reason string
	var retries int
	var next int64
	if err := env.db.QueryRow(`SELECT status,retry_count,next_retry_at,last_error FROM active_credentials WHERE id=?`, issued.CredentialID).Scan(&status, &retries, &next, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "revoke_pending" || retries != 1 || next != now.Add(2*time.Second).Unix() || reason != "UPSTREAM_TIMEOUT" {
		t.Fatalf("timeout state: %s retries=%d next=%d reason=%s", status, retries, next, reason)
	}
	if err := env.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := sqlite.Open(context.Background(), env.path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	// New worker + new database pool: only durable rows/KEK survive.
	worker, err = NewWorker(WorkerOptions{Store: NewSQLStore(reopened), Keys: env.keys, Providers: env.source, Now: clock, BaseBackoff: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("backoff ignored after restart")
	}
	now = now.Add(time.Second)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := reopened.QueryRow(`SELECT status,retry_count,next_retry_at,last_error FROM active_credentials WHERE id=?`, issued.CredentialID).Scan(&status, &retries, &next, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" || retries != 1 || next != 0 || reason != "" || calls.Load() != 2 {
		t.Fatalf("restart recovery: %s retries=%d next=%d calls=%d", status, retries, next, calls.Load())
	}
	t.Log("upstream timeout => revoke_pending retry_count=1 next_retry_at=now+2s; DB reopened; pre-deadline retry suppressed; startup recovery revoked successfully")
}

type finishNotifier struct {
	CredentialStore
	done chan struct{}
}

func (s finishNotifier) Finish(ctx context.Context, old Record, next Outcome) error {
	err := s.CredentialStore.Finish(ctx, old, next)
	if err == nil {
		select {
		case s.done <- struct{}{}:
		default:
		}
	}
	return err
}
func TestWorkerRunImmediatelyScansExpiredLocalWindow(t *testing.T) {
	env := newEnv(t, nil)
	issued, err := env.issuer.Issue(context.Background(), "device-1", query())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.db.Exec(`UPDATE active_credentials SET expires_at=issued_at WHERE id=?`, issued.CredentialID); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	env.api.(*fakeAPI).revoke = func(context.Context, string) (githubapp.RevokeResult, error) {
		calls.Add(1)
		return githubapp.RevokeSucceeded, nil
	}
	done := make(chan struct{}, 1)
	worker, err := NewWorker(WorkerOptions{Store: finishNotifier{NewSQLStore(env.db), done}, Keys: env.keys, Providers: env.source, PollInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- worker.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run waited for poll instead of startup scan")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var status string
	if err := env.db.QueryRow(`SELECT status FROM active_credentials WHERE id=?`, issued.CredentialID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" || calls.Load() != 1 {
		t.Fatal("local expiry was falsely treated as upstream expiry", status)
	}
}
func TestWorkerWakeExponentialBackoffAndSafeErrors(t *testing.T) {
	env := newEnv(t, nil)
	issued, err := env.issuer.Issue(context.Background(), "device-1", query())
	if err != nil {
		t.Fatal(err)
	}
	env.api.(*fakeAPI).revoke = func(context.Context, string) (githubapp.RevokeResult, error) {
		return githubapp.RevokeRetryableFailure, errors.New(env.token)
	}
	now := time.Now().UTC().Truncate(time.Second)
	worker, err := NewWorker(WorkerOptions{Store: NewSQLStore(env.db), Keys: env.keys, Providers: env.source, Now: func() time.Time { return now }, BaseBackoff: 2 * time.Second, MaxBackoff: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Wake(context.Background(), "device-1"); err != nil {
		t.Fatal(err)
	}
	for retry, want := range []time.Duration{2 * time.Second, 4 * time.Second, 4 * time.Second} {
		if err := worker.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		var count int
		var next int64
		var reason, status string
		if err := env.db.QueryRow(`SELECT retry_count,next_retry_at,last_error,status FROM active_credentials WHERE id=?`, issued.CredentialID).Scan(&count, &next, &reason, &status); err != nil {
			t.Fatal(err)
		}
		if count != retry+1 || next != now.Add(want).Unix() || reason != "REVOKE_RETRYABLE" || strings.Contains(reason, env.token) || status != "revoke_pending" {
			t.Fatal("unsafe retry state")
		}
		now = now.Add(want)
	}
}

type failInsertStore struct{ CredentialStore }

func (f failInsertStore) Insert(context.Context, Record) error { return ErrStore }
func TestFailedPersistenceNeverReturnsTokenAndRevokesUpstream(t *testing.T) {
	env := newEnv(t, nil)
	var revoked atomic.Int32
	env.api.(*fakeAPI).revoke = func(context.Context, string) (githubapp.RevokeResult, error) {
		revoked.Add(1)
		return githubapp.RevokeSucceeded, nil
	}
	env.issuer.options.Store = failInsertStore{NewSQLStore(env.db)}
	token, err := env.issuer.Issue(context.Background(), "device-1", query())
	if !errors.Is(err, ErrStore) || token.Token != "" || revoked.Load() != 1 {
		t.Fatal("failed durable commit released an untracked token")
	}
}
func TestRevokeDuringMintIsNotReleased(t *testing.T) {
	env := newEnv(t, nil)
	api := env.api.(*fakeAPI)
	oldCreate := api.create
	api.create = func(ctx context.Context, jwt string, r githubapp.TokenRequest, max time.Duration) (githubapp.InstallationToken, error) {
		if _, err := env.db.Exec(`UPDATE devices SET status='revoked' WHERE id='device-1'`); err != nil {
			t.Fatal(err)
		}
		return oldCreate(ctx, jwt, r, max)
	}
	var cleanup atomic.Int32
	api.revoke = func(context.Context, string) (githubapp.RevokeResult, error) {
		cleanup.Add(1)
		return githubapp.RevokeSucceeded, nil
	}
	issued, err := env.issuer.Issue(context.Background(), "device-1", query())
	if err == nil || issued.Token != "" || cleanup.Load() != 1 {
		t.Fatal("device revoked during mint received token")
	}
}
