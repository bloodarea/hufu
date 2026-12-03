// Admin business helpers enforce bounded JSON, fixed errors and atomic audit/business commits.
// Never return SQL errors, request bodies or opaque configuration in an Admin response.
package runtime

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/tunnel"
)

type adminAPIError struct {
	status int
	code   string
}

func (e *adminAPIError) Error() string       { return e.code }
func apiError(status int, code string) error { return &adminAPIError{status, code} }

func adminJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func adminError(w http.ResponseWriter, status int, code string) {
	adminJSON(w, status, struct {
		Code string `json:"code"`
	}{code})
}
func adminDecode(w http.ResponseWriter, req *http.Request, input any) bool {
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		adminError(w, 415, "json_required")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, req.Body, 64<<10))
	d.DisallowUnknownFields()
	if d.Decode(input) != nil || d.Decode(&struct{}{}) != io.EOF {
		adminError(w, 400, "invalid_request")
		return false
	}
	return true
}

// adminTransact retains only explicitly constructed public errors from business logic.
// audit.Writer intentionally hides underlying driver/sink errors; those remain a fixed 503.
func (r *Runtime) adminTransact(w http.ResponseWriter, req *http.Request, event audit.Event, business func(*sql.Tx) error) bool {
	event.ActorType = "admin"
	event.Decision = "INFO"
	var businessErr error
	_, err := r.writer.Transact(req.Context(), r.db, event, func(tx *sql.Tx) error { businessErr = business(tx); return businessErr })
	if err == nil {
		return true
	}
	var public *adminAPIError
	if errors.As(businessErr, &public) {
		adminError(w, public.status, public.code)
	} else {
		adminError(w, 503, "audited_write_failed")
	}
	return false
}
func requireAffected(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return apiError(404, "record_not_found")
	}
	return nil
}
func (r *Runtime) providerRotate(w http.ResponseWriter, _ *http.Request) {
	adminError(w, http.StatusNotImplemented, "provider_rotation_not_implemented")
}
func (r *Runtime) settingsAuth(w http.ResponseWriter, _ *http.Request) {
	// TOTP enrollment confirmation and atomic session invalidation require a separate contract.
	adminError(w, http.StatusNotImplemented, "auth_reenrollment_not_implemented")
}

type adminGatewayView struct {
	Status               string `json:"status"`
	TunnelAddress        string `json:"tunnel_address"`
	AdminOrigin          string `json:"admin_origin"`
	SPKIFingerprint      string `json:"spki_fingerprint"`
	AdminSPKIFingerprint string `json:"admin_spki_fingerprint"`
	// AccessCode packs the tunnel address and SPKI pin into the single value
	// `hufu connect` accepts. It is an out-of-band trust root: shown here for
	// the operator to transcribe or scan, never sent over the network and never
	// derived from an incoming connection.
	AccessCode string `json:"access_code"`
}
type adminMetricsView struct {
	ActiveDevices     int `json:"active_devices"`
	PendingRequests   int `json:"pending_requests"`
	ActiveCredentials int `json:"active_credentials"`
	TodayAllow        int `json:"today_allow"`
	TodayDeny         int `json:"today_deny"`
}

func (r *Runtime) getOverview(w http.ResponseWriter, req *http.Request) {
	now := time.Now()
	day := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC).UnixMilli()
	// Legacy rows (for example pre-fix device approval audits) stored seconds in
	// the millisecond column, so normalize exactly as the audit read path does;
	// otherwise a same-day decision silently drops out of the counters.
	const normalizedTS = "(CASE WHEN ts>-100000000000 AND ts<100000000000 THEN ts*1000 ELSE ts END)"
	var m adminMetricsView
	err := r.db.QueryRowContext(req.Context(), `SELECT
 (SELECT count(*) FROM devices WHERE status='active' AND (expires_at=0 OR expires_at>?)),
 (SELECT count(*) FROM device_bind_requests WHERE status='pending' AND expires_at>?),
 (SELECT count(*) FROM active_credentials WHERE status='active' AND expires_at>?),
 (SELECT count(*) FROM audit_logs WHERE decision='ALLOW' AND `+normalizedTS+`>=?),
 (SELECT count(*) FROM audit_logs WHERE decision='DENY' AND `+normalizedTS+`>=?)`, now.Unix(), now.Unix(), now.Unix(), day, day).Scan(&m.ActiveDevices, &m.PendingRequests, &m.ActiveCredentials, &m.TodayAllow, &m.TodayDeny)
	if err != nil {
		adminError(w, 503, "overview_unavailable")
		return
	}
	pin := r.fingerprint
	if r.identity != nil {
		if value, e := r.identity.Fingerprint(); e == nil {
			pin = value
		}
	}
	status := "ready"
	if r.stopping.Load() {
		status = "stopping"
	}
	adminJSON(w, 200, struct {
		Gateway adminGatewayView `json:"gateway"`
		Metrics adminMetricsView `json:"metrics"`
	}{
		adminGatewayView{status, r.tunnelAddr, r.adminURL, pin, r.fingerprint, r.accessCode(pin)}, m})
}

// accessCode renders the enrollment code for the current tunnel address and pin.
// An encoding failure is reported as an empty value rather than a wrong code,
// because a malformed code would be transcribed and then rejected at connect time.
func (r *Runtime) accessCode(tunnelPin string) string {
	code, err := tunnel.EncodeConnectCode(r.tunnelAddr, tunnelPin)
	if err != nil {
		return ""
	}
	return code
}
