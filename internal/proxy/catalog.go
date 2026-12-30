// Catalog reads reuse the guarded transport for bounded, allow-listed metadata lookups.
package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

const catalogBodyLimit = 2 << 20

// ReadCatalogGET reuses the guarded direct TLS transport for same-origin,
// bounded catalog reads. It never follows a redirect or returns upstream errors
// as text. The caller must construct the allow-listed query and authorize it.
func (p *Proxy) ReadCatalogGET(ctx context.Context, target *url.URL, authorization string) ([]byte, int, error) {
	if target == nil || target.Scheme != "https" || target.User != nil ||
		target.Fragment != "" || !sameOrigin(p.base, target) {
		return nil, 0, errors.New("proxy: invalid catalog origin")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, errors.New("proxy: invalid catalog target")
	}
	req.Header.Set("Accept", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	// RoundTrip is deliberate: no HTTP client redirect machinery.
	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		return nil, 0, errors.New("proxy: catalog unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	raw, err := readBounded(resp.Body, catalogBodyLimit+1)
	if err != nil || len(raw) > catalogBodyLimit {
		return nil, 0, errors.New("proxy: catalog response unavailable")
	}
	return raw, http.StatusOK, nil
}
