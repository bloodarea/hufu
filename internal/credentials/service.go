// This service binds authorization decisions to SQLite device/policy state, mandatory audit recording, and revocation wakeups; an audit or source failure is an explicit deny, never a silent allow.
package credentials

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bloodarea/hufu/internal/authz"
)

// Revoker wakes the credential-recycling worker after a device revoke has
// marked eligible active_credentials rows as revoke_pending.
type Revoker interface {
	Wake(context.Context, string) error
}

// ACL is the end-to-end authorization gate. It always records the decision
// through its injected sink; an audit write failure converts the result to a
// source-error deny rather than allowing an unrecorded request through.
type ACL struct {
	engine *authz.Engine
	sink   AuditSink
	now    func() time.Time
}

// NewACL binds authz.Engine to the real SQLite sources and requires an audit
// sink. Approval never writes policy records; only explicit ACL rules can allow.
func NewACL(db *sql.DB, sink AuditSink) (*ACL, error) {
	if db == nil {
		return nil, errors.New("credentials: database is required")
	}
	if sink == nil {
		return nil, errors.New("credentials: audit sink is required")
	}
	store := NewSQLStore(db)
	return &ACL{engine: authz.NewEngine(store, store, store, store), sink: sink, now: time.Now}, nil
}

// Evaluate computes and records one access decision. DENY is recorded for every
// rejected request, including an active device with no matching policy.
func (a *ACL) Evaluate(ctx context.Context, request authz.Request) (authz.Decision, error) {
	if a == nil || a.engine == nil || a.sink == nil || ctx == nil {
		return authz.Decision{Reason: authz.SourceError}, errors.New("credentials: ACL unavailable")
	}
	decision := a.engine.Evaluate(ctx, request)
	recordedDecision := "DENY"
	if decision.Allowed {
		recordedDecision = "ALLOW"
	} else if decision.Reason == authz.SourceError {
		recordedDecision = "ERROR"
	}
	event := AuditRecord{
		At:            a.now(),
		DeviceID:      request.DeviceID,
		ProviderID:    request.ProviderID,
		Action:        request.Method,
		Resource:      string(decision.Resource),
		Decision:      recordedDecision,
		Reason:        string(decision.Reason),
		CorrelationID: request.CorrelationID,
	}
	if err := a.sink.Record(ctx, event); err != nil {
		return authz.Decision{Reason: authz.SourceError}, fmt.Errorf("credentials: record access decision: %w", err)
	}
	return decision, nil
}

// Service combines the ACL gate, device state machine, and immediate
// connection/flow interruption. All writes remain scoped to credential/device
// lifecycle tables; no approval operation creates a policy.
type Service struct {
	db       *sql.DB
	store    *SQLStore
	acl      *ACL
	registry *Registry
	revoker  Revoker
	now      func() time.Time
}

// NewService assembles the SQLite-backed gate and lifecycle manager.
func NewService(db *sql.DB, sink AuditSink, revoker Revoker) (*Service, error) {
	if db == nil {
		return nil, errors.New("credentials: database is required")
	}
	acl, err := NewACL(db, sink)
	if err != nil {
		return nil, err
	}
	store := NewSQLStore(db)
	return &Service{
		db:       db,
		store:    store,
		acl:      acl,
		registry: NewRegistry(store),
		revoker:  revoker,
		now:      time.Now,
	}, nil
}

// Registry exposes the admission/registration boundary for transport handlers.
func (s *Service) Registry() *Registry {
	if s == nil {
		return nil
	}
	return s.registry
}

// Authorize uses the assembled SQLite-backed ACL and records every outcome.
func (s *Service) Authorize(ctx context.Context, request authz.Request) (authz.Decision, error) {
	if s == nil || s.acl == nil {
		return authz.Decision{Reason: authz.SourceError}, errors.New("credentials: service unavailable")
	}
	return s.acl.Evaluate(ctx, request)
}

// ApproveDevice activates a non-revoked registered device. This action is
// intentionally status-only: it never inserts, enables, or alters policies.
func (s *Service) ApproveDevice(ctx context.Context, deviceID string) error {
	return s.changeDeviceState(ctx, deviceID, "active", "approve", false)
}

// Pause immediately prevents new sessions/flows and interrupts all registered
// sessions and flows for the device.
func (s *Service) Pause(ctx context.Context, deviceID string) error {
	return s.changeDeviceState(ctx, deviceID, "paused", "pause", true)
}

// Resume restores an active non-revoked device. A revoked device is terminal.
func (s *Service) Resume(ctx context.Context, deviceID string) error {
	return s.changeDeviceState(ctx, deviceID, "active", "resume", false)
}

// Revoke persists terminal device status, interrupts existing traffic, queues
// all revocable active credentials, and wakes the worker. Wake is attempted
// even if a session closer returns an error after the status commit.
func (s *Service) Revoke(ctx context.Context, deviceID string) error {
	if s == nil || s.db == nil || s.registry == nil {
		return errors.New("credentials: service unavailable")
	}
	if s.revoker == nil {
		return ErrRevokerRequired
	}
	closeErr := s.changeDeviceState(ctx, deviceID, "revoked", "revoke", true)
	wakeCtx := context.Background()
	if ctx != nil {
		wakeCtx = context.WithoutCancel(ctx)
	}
	status, statusErr := s.store.DeviceStatus(wakeCtx, deviceID)
	if statusErr != nil || status != "revoked" {
		return errors.Join(closeErr, statusErr)
	}
	wakeErr := s.revoker.Wake(wakeCtx, deviceID)
	return errors.Join(closeErr, wakeErr)
}

func (s *Service) changeDeviceState(ctx context.Context, deviceID, target, operation string, interrupt bool) error {
	if s == nil || s.db == nil || s.registry == nil {
		return errors.New("credentials: service unavailable")
	}
	if ctx == nil || deviceID == "" {
		return errors.New("credentials: context and device ID are required")
	}
	persist := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var current string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM devices WHERE id = ?`, deviceID).Scan(&current); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrDeviceNotFound
			}
			return err
		}
		if err := validateTransition(current, target, operation); err != nil {
			return err
		}
		if target == "revoked" {
			now := s.now().Unix()
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET status = 'revoked', revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, now, deviceID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE active_credentials
				SET status = 'revoke_pending', next_retry_at = ?, last_error = ''
				WHERE device_id = ? AND revoke_supported = 1 AND status = 'active'`, now, deviceID); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE devices SET status = ? WHERE id = ?`, target, deviceID); err != nil {
			return err
		}
		return tx.Commit()
	}
	return s.registry.transition(ctx, deviceID, target, persist, interrupt)
}

func validateTransition(current, target, operation string) error {
	if current == "revoked" {
		if target == "revoked" && operation == "revoke" {
			return nil // idempotent revoke can enqueue any remaining active handles.
		}
		return ErrDeviceRevoked
	}
	switch operation {
	case "approve":
		if current == "active" || current == "paused" {
			return nil
		}
	case "pause":
		if current == "active" || current == "paused" {
			return nil
		}
	case "resume":
		if current == "active" || current == "paused" {
			return nil
		}
	case "revoke":
		if current == "active" || current == "paused" || current == "expired" {
			return nil
		}
	}
	return ErrInvalidTransition
}
