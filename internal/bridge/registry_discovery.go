// These local discovery documents contain no upstream catalog or package names.
package bridge

import (
	"encoding/json"
	"net/http"
)

func (b *Bridge) serveRegistryDiscovery(w http.ResponseWriter, r *http.Request, path string) bool {
	var doc any
	// Do not mint a URL capability for header-authenticated requests.
	base := b.EndpointURL("")
	if b.matchesCapability(b.urlCapability(r)) {
		base = b.ClientURL("")
	}
	switch {
	case b.driver == "nuget" && path == "/v3/index.json":
		doc = map[string]any{"version": "3.0.0", "resources": []any{map[string]string{"@id": base + "/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"}}}
	case b.driver == "composer" && path == "/packages.json":
		doc = map[string]any{"packages": map[string]any{}, "metadata-url": base + "/p2/%package%.json"}
	default:
		return false
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method == "GET" {
		_ = json.NewEncoder(w).Encode(doc)
	}
	return true
}
