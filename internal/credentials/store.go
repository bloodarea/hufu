// Package credentials implements database-backed authorization, device lifecycle
// transitions, and immediate session/flow cancellation.
//
// Sensitive credential material is never projected by these adapters. Audit
// events contain only canonical resource identifiers and stable reason codes.
package credentials

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/authz"
)

// SQLStore is the read-only adapter used by authz.Engine. Device and policy
// state is queried on every authorization decision; no allow facts are cached.
type SQLStore struct {
	DB *sql.DB
}

// NewSQLStore creates the SQLite adapter. A nil database fails closed on reads.
func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{DB: db} }

func (s *SQLStore) KillSwitch(ctx context.Context) (bool, error) {
	if s == nil || s.DB == nil {
		return false, errors.New("credentials: database unavailable")
	}
	var value string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM meta_config WHERE key = 'global_kill_switch'`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // absent configuration means no configured global stop.
	}
	if err != nil {
		return false, err
	}
	value = strings.TrimSpace(value)
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("credentials: invalid global kill switch value")
	}
	return parsed, nil
}

func (s *SQLStore) Device(ctx context.Context, id string) (authz.Device, error) {
	if s == nil || s.DB == nil {
		return authz.Device{}, errors.New("credentials: database unavailable")
	}
	var device authz.Device
	err := s.DB.QueryRowContext(ctx, `SELECT id, status, expires_at FROM devices WHERE id = ?`, id).Scan(&device.ID, &device.Status, &device.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return authz.Device{}, authz.ErrNotFound
	}
	return device, err
}

func (s *SQLStore) DeviceStatus(ctx context.Context, id string) (string, error) {
	if s == nil || s.DB == nil {
		return "", errors.New("credentials: database unavailable")
	}
	var status string
	err := s.DB.QueryRowContext(ctx, `SELECT status FROM devices WHERE id = ?`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDeviceNotFound
	}
	return status, err
}

func (s *SQLStore) Provider(ctx context.Context, id string) (authz.Provider, error) {
	if s == nil || s.DB == nil {
		return authz.Provider{}, errors.New("credentials: database unavailable")
	}
	var provider authz.Provider
	// driver lives in the non-secret config_json; SQLite's JSON1 keeps it out of
	// the schema so the value cannot drift from the rest of the provider config.
	var driver sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT id, kind, status, json_extract(config_json, '$.driver') FROM providers WHERE id = ?`, id).
		Scan(&provider.ID, &provider.Kind, &provider.Status, &driver)
	if errors.Is(err, sql.ErrNoRows) {
		return authz.Provider{}, authz.ErrNotFound
	}
	if err != nil {
		return authz.Provider{}, err
	}
	provider.Driver = driver.String
	return provider, nil
}

func (s *SQLStore) Policies(ctx context.Context, deviceID, providerID string) ([]authz.Policy, error) {
	if s == nil || s.DB == nil {
		return nil, errors.New("credentials: database unavailable")
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, device_id, provider_id, resource_pattern, actions_json, route_mode, max_ttl_sec, enabled
		FROM policies WHERE device_id = ? AND provider_id = ?`, deviceID, providerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	policies := make([]authz.Policy, 0)
	for rows.Next() {
		var policy authz.Policy
		var enabled int
		if err := rows.Scan(&policy.ID, &policy.DeviceID, &policy.ProviderID, &policy.ResourcePattern, &policy.ActionsJSON, &policy.RouteMode, &policy.MaxTTLSec, &enabled); err != nil {
			return nil, err
		}
		policy.Enabled = enabled == 1
		policies = append(policies, policy)
	}
	return policies, rows.Err()
}

// AuditRecord is the deliberately narrow, non-secret audit contract for ACL
// decisions. It excludes raw URLs, headers, and all credential values.
// CorrelationID is server-generated request metadata used to join an audit row
// with the request that produced it; it is never derived from client input.
type AuditRecord struct {
	At            time.Time
	DeviceID      string
	ProviderID    string
	Action        string
	Resource      string
	Decision      string
	Reason        string
	CorrelationID string
}

// AuditSink is injected so the credential package does not depend on the audit
// bus implementation. Implementations must append rather than mutate history.
type AuditSink interface {
	Record(context.Context, AuditRecord) error
}

// SQLAuditSink appends compact decision records to the frozen audit_logs table.
type SQLAuditSink struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s *SQLAuditSink) Record(ctx context.Context, event AuditRecord) error {
	if s == nil || s.DB == nil {
		return errors.New("credentials: audit sink unavailable")
	}
	if event.Decision != "ALLOW" && event.Decision != "DENY" && event.Decision != "ERROR" && event.Decision != "INFO" {
		return errors.New("credentials: invalid audit decision")
	}
	if event.Action == "" {
		event.Action = "access"
	}
	deviceID, err := nullableForeignKey(ctx, s.DB, "devices", event.DeviceID)
	if err != nil {
		return err
	}
	providerID, err := nullableForeignKey(ctx, s.DB, "providers", event.ProviderID)
	if err != nil {
		return err
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	at := event.At
	if at.IsZero() {
		at = now()
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT INTO audit_logs (ts, actor_type, device_id, provider_id, action, resource, decision, reason)
		VALUES (?, 'device', ?, ?, ?, ?, ?, ?)`, at.Unix(), deviceID, providerID, event.Action, event.Resource, event.Decision, event.Reason)
	return err
}

// The table and column identifiers are constants at call sites; values remain
// parameterized. Unknown IDs are stored as NULL to satisfy the frozen FKs.
func nullableForeignKey(ctx context.Context, db *sql.DB, table, id string) (any, error) {
	if id == "" {
		return nil, nil
	}
	if table != "devices" && table != "providers" {
		return nil, errors.New("credentials: invalid audit foreign key")
	}
	var found string
	err := db.QueryRowContext(ctx, `SELECT id FROM `+table+` WHERE id = ?`, id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return found, nil
}
