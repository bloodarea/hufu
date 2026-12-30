// kill_switch.go adapts the durable runtime kill switch to authorization and managed flows.
package runtime

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/authz"
)

// BackgroundWorker is an independently scheduled runtime worker, such as
// active-credential revocation reconciliation. Kill-switch changes do not stop it.
type BackgroundWorker interface {
	Run(context.Context) error
}

var ErrGlobalKillSwitchEnabled = errors.New("runtime: global kill switch enabled")

// Authorize evaluates a request using the runtime's SQLite-backed authz engine.
// The engine reads global_kill_switch before consulting device/provider policies.
func (r *Runtime) Authorize(ctx context.Context, request authz.Request) (authz.Decision, error) {
	if r == nil || r.credentialService == nil {
		return authz.Decision{Reason: authz.SourceError}, errors.New("runtime: credential authorization unavailable")
	}
	return r.authorizeRuntime(ctx, request)
}

// RegisterManagedFlow registers one in-flight managed flow. A successful global
// kill-switch transaction cancels it, and registration is serialized against
// that transaction so flows cannot slip in after the switch is committed.
func (r *Runtime) RegisterManagedFlow(parent context.Context, deviceID string) (context.Context, func(), error) {
	if r == nil || r.credentialService == nil || parent == nil {
		return nil, nil, errors.New("runtime: managed flow registry unavailable")
	}
	r.killSwitchMu.Lock()
	defer r.killSwitchMu.Unlock()
	enabled, err := r.KillSwitchEnabled(parent)
	if err != nil {
		return nil, nil, err
	}
	if enabled {
		return nil, nil, ErrGlobalKillSwitchEnabled
	}
	flowParent, cancel := context.WithCancel(parent)
	stopSwitch := context.AfterFunc(r.killSwitchCtx, cancel)
	flowCtx, unregister, err := r.credentialService.Registry().RegisterFlow(flowParent, deviceID)
	if err != nil {
		stopSwitch()
		cancel()
		return nil, nil, err
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			stopSwitch()
			unregister()
			cancel()
		})
	}
	return flowCtx, cleanup, nil
}

// persistKillSwitch updates the single authoritative key with its audit event in
// one transaction. Flow cancellation happens only after a successful commit.
func (r *Runtime) persistKillSwitch(ctx context.Context, enabled bool) error {
	if r == nil || r.db == nil || r.writer == nil || ctx == nil {
		return errors.New("runtime: kill switch unavailable")
	}
	r.killSwitchMu.Lock()
	defer r.killSwitchMu.Unlock()
	value, reason := "0", "disabled"
	if enabled {
		value, reason = "1", "enabled"
	}
	_, err := r.writer.Transact(ctx, r.db, audit.Event{
		ActorType: "admin", Action: "kill_switch_changed", Decision: "INFO", Reason: reason,
	}, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO meta_config(key,value,updated_at) VALUES('global_kill_switch',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, value, time.Now().UnixMilli())
		return err
	})
	if err != nil {
		return err
	}
	if enabled {
		r.killSwitchCancel()
	} else if r.killSwitchCtx.Err() != nil {
		r.killSwitchCtx, r.killSwitchCancel = context.WithCancel(context.Background())
	}
	return nil
}
