// admin_update.go wires the authenticated update workflow into the Admin API.
// Apply requires password step-up, a durable audit record and normal desktop drain.
package runtime

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/bloodarea/hufu/internal/audit"
)

func updateError(w http.ResponseWriter, e error) {
	code := e.Error()
	// Never relay arbitrary filesystem/HTTP errors; only fixed update status codes
	// can cross the Admin boundary.
	if strings.HasPrefix(code, "update_") && !strings.ContainsAny(code, " :\n\r\\/") {
		adminError(w, http.StatusBadGateway, code)
		return
	}
	adminError(w, http.StatusServiceUnavailable, "update_failed")
}
func (r *Runtime) checkUpdate(w http.ResponseWriter, req *http.Request) {
	if r.updater == nil {
		adminError(w, 503, "update_unavailable")
		return
	}
	v, e := r.updater.Check(req.Context())
	if e != nil {
		updateError(w, e)
		return
	}
	adminJSON(w, 200, v)
}

type updateRequest struct {
	Version string `json:"version"`
}

func (r *Runtime) prepareUpdate(w http.ResponseWriter, req *http.Request) {
	if r.updater == nil || r.desktopService == nil || !loopbackBootstrapRequest(req) {
		adminError(w, 403, "update_manual_only")
		return
	}
	var input updateRequest
	if !adminDecode(w, req, &input) {
		return
	}
	if e := r.updater.Prepare(req.Context(), input.Version); e != nil {
		updateError(w, e)
		return
	}
	adminJSON(w, 200, map[string]string{"version": input.Version, "status": "ready"})
}
func (r *Runtime) applyUpdate(w http.ResponseWriter, req *http.Request) {
	d := r.desktopService
	if r.updater == nil || d == nil || !loopbackBootstrapRequest(req) {
		adminError(w, 403, "update_manual_only")
		return
	}
	var input updateRequest
	if !adminDecode(w, req, &input) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.done != nil || d.updateArmed || d.current != r || d.ctx.Err() != nil {
		adminError(w, 409, "update_busy")
		return
	}
	if !r.adminTransact(w, req, audit.Event{Action: "software.update_requested"}, func(_ *sql.Tx) error { return nil }) {
		return
	}
	if e := r.updater.Arm(input.Version); e != nil {
		updateError(w, e)
		return
	}
	d.updateArmed = true
	adminJSON(w, 202, map[string]string{"status": "applying"})
	_ = http.NewResponseController(w).Flush()
	close(d.updateQuit)
}
