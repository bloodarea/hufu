// This file contains read-only Admin device and audit projections. They must remain behind Security middleware and must never expose upstream credential fields.
package runtime

import (
	"database/sql"
	"net/http"
	"strconv"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
)

type adminDeviceView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
	ExpiresAt   int64  `json:"expires_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
	RevokedAt   *int64 `json:"revoked_at,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

type adminPendingBindView struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	SourceIP    string `json:"source_ip"`
	Status      string `json:"status"`
	CreatedAt   int64  `json:"created_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

func (r *Runtime) getDevices(w http.ResponseWriter, req *http.Request) {
	page, ok := adminListQuery(w, req, 200, "id", "name", "hostname", "fingerprint", "status")
	if !ok {
		return
	}
	if !r.countAdminList(w, req, "devices", &page) {
		return
	}
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,name,hostname,os,arch,fingerprint,status,expires_at,last_seen_at,revoked_at,created_at FROM devices WHERE `+page.where+` ORDER BY created_at DESC,id LIMIT ? OFFSET ?`, page.bounds()...)
	if err != nil {
		http.Error(w, "devices unavailable", http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	devices := make([]adminDeviceView, 0)
	for rows.Next() {
		var device adminDeviceView
		var revoked sql.NullInt64
		if err := rows.Scan(&device.ID, &device.Name, &device.Hostname, &device.OS, &device.Arch, &device.Fingerprint, &device.Status, &device.ExpiresAt, &device.LastSeenAt, &revoked, &device.CreatedAt); err != nil {
			http.Error(w, "devices unavailable", http.StatusServiceUnavailable)
			return
		}
		if revoked.Valid {
			value := revoked.Int64
			device.RevokedAt = &value
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "devices unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = rows.Close()
	requests, err := r.binding.ListPending(req.Context())
	if err != nil {
		adminError(w, 503, "pending_bind_requests_unavailable")
		return
	}
	pending := make([]adminPendingBindView, 0)
	for _, request := range requests {
		if request.ExpiresAt.Unix() <= time.Now().Unix() {
			continue
		}
		pending = append(pending, adminPendingBindView{request.ID, request.Fingerprint, request.Hostname, request.OS, request.Arch, request.ClientIP, request.Status, request.CreatedAt.Unix(), request.ExpiresAt.Unix()})
	}
	if page.enabled {
		adminJSON(w, 200, map[string]any{"devices": devices, "pending_bind_requests": pending, "total": page.Total, "limit": page.Limit, "offset": page.Offset, "next_offset": page.NextOffset})
		return
	}
	adminJSON(w, 200, struct {
		Devices []adminDeviceView      `json:"devices"`
		Pending []adminPendingBindView `json:"pending_bind_requests"`
	}{devices, pending})
}

func (r *Runtime) getAudit(w http.ResponseWriter, req *http.Request) {
	query := req.URL.Query()
	for _, values := range query {
		if len(values) != 1 {
			adminError(w, 400, "invalid_audit_filter")
			return
		}
	}
	where := "1=1"
	args := make([]any, 0)
	decision := query.Get("decision")
	if decision != "" && decision != "ALL" {
		switch decision {
		case "ALLOW", "DENY", "ERROR", "INFO":
		default:
			adminError(w, 400, "invalid_audit_decision")
			return
		}
		where += " AND decision=?"
		args = append(args, decision)
	}
	for _, column := range []string{"device_id", "provider_id"} {
		if value := query.Get(column); value != "" {
			if len(value) > 255 {
				adminError(w, 400, "invalid_audit_filter")
				return
			}
			where += " AND " + column + "=?"
			args = append(args, value)
		}
	}
	// Legacy credential/bind sinks wrote seconds; newer Writer rows use milliseconds.
	const normalizedTS = "(CASE WHEN ts>-100000000000 AND ts<100000000000 THEN ts*1000 ELSE ts END)"
	var from, to time.Time
	for _, bound := range []string{"from", "to"} {
		if value := query.Get(bound); value != "" {
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				adminError(w, 400, "invalid_audit_time")
				return
			}
			op := ">="
			if bound == "from" {
				from = parsed
			} else {
				to = parsed
				op = "<="
			}
			where += " AND " + normalizedTS + op + "?"
			args = append(args, parsed.UnixMilli())
		}
	}
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		adminError(w, 400, "invalid_audit_range")
		return
	}
	limit := 100
	if value := query.Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 500 {
			adminError(w, 400, "invalid_audit_limit")
			return
		}
		limit = parsed
	}
	args = append(args, limit)
	rows, err := r.db.QueryContext(req.Context(), `SELECT id,ts,action,decision,correlation_id,resource,reason,latency_ms,bytes_in,bytes_out,actor_type,device_id,provider_id FROM audit_logs WHERE `+where+` ORDER BY `+normalizedTS+` DESC,id DESC LIMIT ?`, args...)
	if err != nil {
		adminError(w, 503, "audit_unavailable")
		return
	}
	defer rows.Close()
	events := make([]auditRowView, 0)
	for rows.Next() {
		var id, ts int64
		var action, decision, correlationID, resource, reason string
		var latency, bytesIn, bytesOut int64
		var actor, device, provider sql.NullString
		if rows.Scan(&id, &ts, &action, &decision, &correlationID, &resource, &reason, &latency, &bytesIn, &bytesOut, &actor, &device, &provider) != nil {
			adminError(w, 503, "audit_unavailable")
			return
		}
		projected := adminAuditProjection(audit.Event{ID: id, TS: ts, Action: action, Decision: decision}, "")
		events = append(events, auditRowView{
			ID:            projected.ID,
			ActorType:     publicAuditActor(actor.String),
			DeviceID:      publicAuditRef(device),
			ProviderID:    publicAuditRef(provider),
			Time:          projected.Time,
			Kind:          projected.Kind,
			Outcome:       projected.Outcome,
			CorrelationID: audit.Redact(correlationID),
			Resource:      audit.Redact(resource),
			Reason:        audit.Redact(reason),
			LatencyMS:     latency,
			BytesIn:       bytesIn,
			BytesOut:      bytesOut,
		})
	}
	if rows.Err() != nil {
		adminError(w, 503, "audit_unavailable")
		return
	}
	adminJSON(w, 200, events)
}

func publicAuditActor(actor string) string {
	switch actor {
	case "admin", "device", "system":
		return actor
	}
	return ""
}
func publicAuditRef(ref sql.NullString) *string {
	if !ref.Valid || ref.String == "" {
		return nil
	}
	value := audit.Redact(ref.String)
	return &value
}
