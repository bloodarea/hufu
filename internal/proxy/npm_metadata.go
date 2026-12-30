// Rewrites only npm archive references that round-trip to the authorized package
// on this provider. The archive itself continues through the streaming proxy.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/bloodarea/hufu/internal/resource"
)

type npmMetadataKey struct{}
type npmMetadata struct {
	bridge, pkg string
}

// WithNPMMetadata records an output-only loopback URL. It is never used as an
// outbound network destination. Only call this after authorizing npm:install.
func WithNPMMetadata(r *http.Request, provider string, pkg resource.Resource) *http.Request {
	origins := r.Header.Values("X-Hufu-Npm-Origin")
	if len(origins) != 1 || !strings.HasPrefix(string(pkg), "@") {
		return r
	}
	u, err := url.Parse(origins[0])
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		return r
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || origins[0] != "http://127.0.0.1:"+strconv.FormatUint(port, 10) {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), npmMetadataKey{}, npmMetadata{origins[0] + "/p/" + url.PathEscape(provider), string(pkg)}))
}

func npmMetadataRequest(r *http.Request) (npmMetadata, bool) {
	m, ok := r.Context().Value(npmMetadataKey{}).(npmMetadata)
	if !ok || r.Method != http.MethodGet {
		return m, false
	}
	p := r.URL.Path
	prefix := "/" + m.pkg
	return m, p == prefix || strings.HasPrefix(p, prefix+"/") &&
		!strings.Contains(strings.TrimPrefix(p, prefix+"/"), "/")
}

func jsonMediaType(contentType string) bool {
	m, _, err := mime.ParseMediaType(contentType)
	return err == nil && (m == "application/json" || m == "application/vnd.npm.install-v1+json")
}

// Packuments need a structural rewrite, so cap their parse at a fixed size.
// The independent archive route and all other response bodies stay streaming.
const maxNPMPackument = 8 << 20

func (p *Proxy) writeNPMMetadata(w http.ResponseWriter, resp *http.Response, m npmMetadata, basePath string, activity *activityTimer) {
	var root map[string]any
	r := &io.LimitedReader{R: &activityReadCloser{ReadCloser: resp.Body, activity: activity}, N: maxNPMPackument + 1}
	dec := json.NewDecoder(r)
	dec.UseNumber()
	var extra any
	if dec.Decode(&root) != nil || root == nil || dec.Decode(&extra) != io.EOF || r.N == 0 {
		http.Error(w, "invalid or oversized npm metadata", http.StatusBadGateway)
		return
	}
	rewrite := func(obj map[string]any) {
		dist, _ := obj["dist"].(map[string]any)
		raw, ok := dist["tarball"].(string)
		if !ok {
			return
		}
		if route := npmArchiveRoute(p.base, basePath, m.pkg, raw); route != "" {
			dist["tarball"] = m.bridge + route
		}
	}
	rewrite(root) // GET /@scope/package/version
	if versions, ok := root["versions"].(map[string]any); ok {
		for _, entry := range versions {
			if version, ok := entry.(map[string]any); ok {
				rewrite(version)
			}
		}
	}
	// No upstream validators for metadata containing an ephemeral bridge URL.
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(root)
}

func npmArchiveRoute(base *url.URL, basePath, pkg, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !sameOrigin(base, u) || u.User != nil || u.Opaque != "" ||
		u.Fragment != "" || u.ForceQuery || u.RawQuery != "" {
		return ""
	}
	prefix := basePath + "/" + pkg + "/-/"
	if !strings.HasPrefix(u.Path, prefix) || !strings.HasSuffix(u.Path, ".tgz") {
		return ""
	}
	route := strings.TrimPrefix(u.Path, basePath)
	// Require an exact canonical round trip: no escape sequences left after
	// decoding and no path spelling that changes upstream normalization.
	if bytes.ContainsAny([]byte(route), "%\\") {
		return ""
	}
	rel := &url.URL{Path: route}
	canonical, err := normalizedPath(rel)
	if err != nil || canonical != route {
		return ""
	}
	res, action, err := resource.Resolve("npm", http.MethodGet, route, "")
	if err != nil || string(res) != pkg || action != resource.NPMInstall {
		return ""
	}
	return rel.EscapedPath()
}
