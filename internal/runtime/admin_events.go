// Admin SSE projects the audit bus into C9's four safe string fields without exposing raw audit records.
// Authorization audit adapters publish only after durable commit; rollback must never emit an event.
package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/credentials"
)

// auditTime also reads pre-adapter audit rows written by legacy package sinks in seconds.
func auditTime(ts int64) time.Time {
	if ts > -100_000_000_000 && ts < 100_000_000_000 {
		return time.Unix(ts, 0).UTC()
	}
	return time.UnixMilli(ts).UTC()
}
func adminAuditProjection(event audit.Event, id string) admin.AuditEvent {
	if id == "" {
		id = strconv.FormatInt(event.ID, 10)
	}
	return admin.AuditEvent{ID: id, Time: auditTime(event.TS).Format(time.RFC3339Nano), Kind: audit.Redact(event.Action), Outcome: event.Decision, CorrelationID: audit.Redact(event.CorrelationID)}
}

// auditRowView is the REST read model for the audit ledger. It extends the
// frozen SSE projection with the columns the console must display when a row is
// expanded (resource, reason, correlation id, traffic counters, latency).
// Every field is redacted or structural: no header, token or credential value.
type auditRowView struct {
	ActorType     string  `json:"actor_type"`
	DeviceID      *string `json:"device_id"`
	ProviderID    *string `json:"provider_id"`
	ID            string  `json:"id"`
	Time          string  `json:"time"`
	Kind          string  `json:"kind"`
	Outcome       string  `json:"outcome"`
	CorrelationID string  `json:"correlation_id"`
	Resource      string  `json:"resource"`
	Reason        string  `json:"reason"`
	LatencyMS     int64   `json:"latency_ms"`
	BytesIn       int64   `json:"bytes_in"`
	BytesOut      int64   `json:"bytes_out"`
}

func (r *Runtime) getEvents(w http.ResponseWriter, req *http.Request) {
	session, ok := admin.SessionFromContext(req.Context())
	if !ok || session.Revoked() == nil || !time.Now().Before(session.ExpiresAt) {
		adminError(w, 401, "session_missing")
		return
	}
	select {
	case <-session.Revoked():
		adminError(w, 401, "session_missing")
		return
	default:
	}
	expiry := time.NewTimer(time.Until(session.ExpiresAt))
	defer expiry.Stop()
	sub, err := r.bus.Subscribe(req.Header.Get("Last-Event-ID"))
	if err != nil {
		if errors.Is(err, audit.ErrInvalidCursor) {
			adminError(w, 400, "invalid_cursor")
		} else {
			adminError(w, 409, "replay_unavailable")
		}
		return
	}
	defer sub.Close()
	controller := http.NewResponseController(w)
	defer controller.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	write := func(data string) bool {
		select {
		case <-session.Revoked():
			return false
		case <-req.Context().Done():
			return false
		case <-r.adminShutdown:
			return false
		default:
		}
		if !time.Now().Before(session.ExpiresAt) {
			return false
		}
		deadline := time.Now().Add(10 * time.Second)
		if session.ExpiresAt.Before(deadline) {
			deadline = session.ExpiresAt
		}
		_ = controller.SetWriteDeadline(deadline)
		if _, err := fmt.Fprint(w, data); err != nil {
			return false
		}
		return controller.Flush() == nil
	}
	if !write("retry: 1000\n\n") {
		return
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-req.Context().Done():
			return
		case <-session.Revoked():
			return
		case <-expiry.C:
			return
		case <-r.adminShutdown:
			return
		case message, ok := <-sub.Events():
			if !ok || sub.Err() != nil {
				if errors.Is(sub.Err(), audit.ErrSlowConsumer) {
					write("event: gap\ndata: {\"code\":\"slow_consumer\"}\n\n")
				}
				return
			}
			data, err := json.Marshal(adminAuditProjection(message.Event, message.ID))
			if err != nil {
				return
			}
			if !write("id: " + message.ID + "\nevent: audit\ndata: " + string(data) + "\n\n") {
				return
			}
		case <-heartbeat.C:
			if !write(": keepalive\n\n") {
				return
			}
		}
	}
}

// Authorization attempts use nullable refs even if a device or provider was
// removed. Resolve the refs in the same insert, so there is no read snapshot
// that must be promoted to a writer while other requests are appending.
type runtimeAuthorizationAudit struct{ runtime *Runtime }

func (a runtimeAuthorizationAudit) Record(ctx context.Context, record credentials.AuditRecord) error {
	r := a.runtime
	event := audit.Event{ActorType: "device", DeviceID: record.DeviceID, ProviderID: record.ProviderID, Action: record.Action, Resource: record.Resource, Decision: record.Decision, Reason: record.Reason, CorrelationID: record.CorrelationID, TS: record.At.UnixMilli()}
	if record.At.IsZero() {
		event.TS = time.Now().UnixMilli()
	}
	return r.writer.RecordAuthorization(ctx, r.db, event)
}
