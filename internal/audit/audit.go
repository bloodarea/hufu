// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；审计失败回滚业务事务，禁止修改或删除审计。
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Event contains metadata only; never put request bodies or opaque secrets here.
// TS is Unix milliseconds, matching the frozen SQLite schema's integer column.
type Event struct {
	ID            int64  `json:"id"`
	TS            int64  `json:"ts"`
	CorrelationID string `json:"correlation_id"`
	ActorType     string `json:"actor_type"`
	DeviceID      string `json:"device_id,omitempty"`
	ProviderID    string `json:"provider_id,omitempty"`
	Action        string `json:"action"`
	Resource      string `json:"resource"`
	RouteMode     string `json:"route_mode"`
	Decision      string `json:"decision"`
	HTTPStatus    int    `json:"http_status"`
	BytesIn       int64  `json:"bytes_in"`
	BytesOut      int64  `json:"bytes_out"`
	LatencyMS     int64  `json:"latency_ms"`
	ClientIP      string `json:"client_ip"`
	Reason        string `json:"reason"`
}

func (e Event) sanitized() Event {
	e.CorrelationID = Redact(e.CorrelationID)
	e.ActorType = Redact(e.ActorType)
	e.DeviceID = Redact(e.DeviceID)
	e.ProviderID = Redact(e.ProviderID)
	e.Action = Redact(e.Action)
	e.Resource = Redact(e.Resource)
	e.RouteMode = Redact(e.RouteMode)
	e.Decision = Redact(e.Decision)
	e.ClientIP = Redact(e.ClientIP)
	e.Reason = Redact(e.Reason)
	return e
}

// MarshalJSON provides a final redaction boundary for SSE and JSON logs.
func (e Event) MarshalJSON() ([]byte, error) {
	type plain Event
	return json.Marshal(plain(e.sanitized()))
}

// String keeps ordinary fmt/log rendering redacted as well.
func (e Event) String() string {
	data, _ := e.MarshalJSON()
	return string(data)
}

// GoString also protects the %#v debug representation used by fmt/log.
func (e Event) GoString() string { return e.String() }

var (
	// Errors intentionally omit underlying driver/sink text, which may echo secrets.
	ErrPersistence = errors.New("audit: persistence failed; operation denied")
	ErrTransaction = errors.New("audit: transaction failed; operation denied")
	ErrOperation   = errors.New("audit: business operation failed")
)

// Sink is the sole storage extension point. Implementations must insert using
// exactly the supplied transaction and must not commit, publish, or log input.
type Sink interface {
	Insert(context.Context, *sql.Tx, Event) (Event, error)
}

// SQLiteSink appends to the schema managed by internal/store/sqlite.Open.
// Its zero value is ready for use; it has no UPDATE or DELETE path.
type SQLiteSink struct {
	// ResolveOptionalReferences is used by authorization events, which must
	// record denied references even if an unregistered/deleted row is absent.
	// Keep the lookups in the INSERT: a deferred SQLite transaction that
	// reads first can fail to upgrade its WAL snapshot during concurrent writes.
	resolveOptionalReferences bool
}

func (s SQLiteSink) Insert(ctx context.Context, tx *sql.Tx, event Event) (Event, error) {
	if tx == nil {
		return Event{}, ErrTransaction
	}
	e := event.sanitized()
	if e.TS == 0 {
		e.TS = time.Now().UnixMilli()
	}
	if e.ActorType == "" {
		e.ActorType = "system"
	}
	if e.Decision == "" {
		e.Decision = "INFO"
	}
	const columns = `INSERT INTO audit_logs
		(ts,correlation_id,actor_type,device_id,provider_id,action,resource,route_mode,decision,http_status,bytes_in,bytes_out,latency_ms,client_ip,reason) `
	values := []any{e.TS, e.CorrelationID, e.ActorType, e.DeviceID, e.ProviderID, e.Action, e.Resource, e.RouteMode, e.Decision, e.HTTPStatus, e.BytesIn, e.BytesOut, e.LatencyMS, e.ClientIP, e.Reason}
	if s.resolveOptionalReferences {
		err := tx.QueryRowContext(ctx, columns+`
			VALUES (?,?,?,(SELECT id FROM devices WHERE id=?),(SELECT id FROM providers WHERE id=?),?,?,?,?,?,?,?,?,?,?)
			RETURNING id,COALESCE(device_id,''),COALESCE(provider_id,'')`, values...).Scan(&e.ID, &e.DeviceID, &e.ProviderID)
		if err != nil {
			return Event{}, ErrPersistence
		}
		return e, nil
	}
	result, err := tx.ExecContext(ctx, columns+`
		VALUES (?,?,?,NULLIF(?,''),NULLIF(?,''),?,?,?,?,?,?,?,?,?,?)`, values...)
	if err != nil {
		return Event{}, ErrPersistence
	}
	e.ID, err = result.LastInsertId()
	if err != nil {
		return Event{}, ErrPersistence
	}
	return e, nil
}

// Writer enforces the persistence gate. Use Transact for commit-aware SSE.
type Writer struct {
	sink Sink
	bus  *Bus
}

// NewWriter uses the injected insert-only sink and an optional (nil) SSE bus.
func NewWriter(sink Sink, bus *Bus) *Writer { return &Writer{sink: sink, bus: bus} }

// AppendTx appends in a caller-owned transaction. Any audit failure actively
// rolls back the entire transaction, even if the caller ignores the error.
// Success does not commit or publish: use Transact for automatic post-commit SSE.
func (w *Writer) AppendTx(ctx context.Context, tx *sql.Tx, event Event) (Event, error) {
	if tx == nil {
		return Event{}, ErrTransaction
	}
	if w == nil || w.sink == nil {
		_ = tx.Rollback()
		return Event{}, ErrPersistence
	}
	e, err := w.sink.Insert(ctx, tx, event.sanitized())
	if err != nil {
		_ = tx.Rollback()
		return Event{}, ErrPersistence
	}
	return e.sanitized(), nil
}

// RecordAuthorization appends a single decision, allowing absent references on
// denials. The configured sink and post-commit publication gate still apply.
func (w *Writer) RecordAuthorization(ctx context.Context, db *sql.DB, event Event) error {
	if w == nil {
		return ErrPersistence
	}
	writer := *w
	if sqlite, ok := w.sink.(SQLiteSink); ok {
		sqlite.resolveOptionalReferences = true
		writer.sink = sqlite
	}
	_, err := writer.Transact(ctx, db, event, func(*sql.Tx) error { return nil })
	return err
}

// Transact runs business and audit writes in one transaction and publishes only
// after Commit succeeds. The callback must not commit/rollback or perform
// external side effects; those cannot be made atomic with a SQLite transaction.
func (w *Writer) Transact(ctx context.Context, db *sql.DB, event Event, business func(*sql.Tx) error) (Event, error) {
	if db == nil || business == nil {
		return Event{}, ErrTransaction
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Event{}, ErrTransaction
	}
	defer tx.Rollback()
	if err := business(tx); err != nil {
		return Event{}, ErrOperation
	}
	e, err := w.AppendTx(ctx, tx, event)
	if err != nil {
		return Event{}, err
	}
	if err := tx.Commit(); err != nil {
		return Event{}, ErrTransaction
	}
	if w.bus != nil {
		w.bus.Publish(e)
	}
	return e, nil
}
