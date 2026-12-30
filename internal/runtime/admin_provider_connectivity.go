// Admin provider connectivity handlers expose anonymous probe results.
package runtime

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/bloodarea/hufu/internal/proxy"
)

// This intentionally fetches no decrypted credential, config allow-list or
// caller URL. An unconfigured provider can still have a reachable endpoint.
var providerConnectivitySlots = make(chan struct{}, 4)

func (r *Runtime) checkProviderConnection(w http.ResponseWriter, req *http.Request) {
	if req.ContentLength != 0 {
		adminError(w, 400, "invalid_request")
		return
	}
	var base, status string
	err := r.db.QueryRowContext(req.Context(), `SELECT base_url,status FROM providers WHERE id=?`, req.PathValue("id")).Scan(&base, &status)
	if errors.Is(err, sql.ErrNoRows) {
		adminError(w, 404, "provider_not_found")
		return
	}
	if err != nil {
		adminError(w, 503, "provider_unavailable")
		return
	}
	if status != "active" || !safeProviderURL(base) {
		adminError(w, 409, "provider_unavailable")
		return
	}
	select {
	case providerConnectivitySlots <- struct{}{}:
		defer func() { <-providerConnectivitySlots }()
	default:
		adminError(w, 429, "probe_busy")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	adminJSON(w, 200, proxy.ProbeHTTPS(req.Context(), base))
}
