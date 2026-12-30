// Gitea resource catalog helpers derive prefixes for exact repository names.
package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/proxy"
)

var resourceCatalogSlots = make(chan struct{}, 4)
var giteaCatalogVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9._+-]+)?$`)
var giteaCatalogOwner = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Accept only the documented Gitea npm registry shape. The deployment prefix
// is retained and the API owner is not assumed to equal an npm scope.
func giteaCatalogPrefix(path string) (prefix, owner string, ok bool) {
	path = strings.TrimSuffix(path, "/")
	const marker = "/api/packages/"
	at := strings.LastIndex(path, marker)
	if at < 0 || !strings.HasSuffix(path, "/npm") {
		return "", "", false
	}
	owner = strings.TrimSuffix(path[at+len(marker):], "/npm")
	if !giteaCatalogOwner.MatchString(owner) {
		return "", "", false
	}
	return path[:at], owner, true
}

func (r *Runtime) providerResourceUpstream(ctx context.Context, id, kind, base, query string, cfg providerRuntimeConfig) ([]string, bool, string) {
	if !safeProviderURL(base) || (kind != "genericgit" && (kind != "registry" || cfg.Driver != "" && cfg.Driver != "npm")) {
		return nil, false, "inventory_unavailable"
	}
	u, err := url.Parse(base)
	if err != nil || u.RawPath != "" || strings.Contains(u.Path, "\\") {
		return nil, false, "inventory_unavailable"
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return nil, false, "inventory_unavailable"
		}
	}
	prefix := strings.TrimSuffix(u.Path, "/")
	const perPage = 50
	var owner string
	if kind == "registry" {
		var yes bool
		prefix, owner, yes = giteaCatalogPrefix(u.Path)
		if !yes {
			return nil, false, "inventory_unavailable"
		}
	}
	select {
	case resourceCatalogSlots <- struct{}{}:
		defer func() { <-resourceCatalogSlots }()
	default:
		return nil, false, "catalog_busy"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client, err := proxy.New(proxy.Config{BaseURL: base, AllowPrivateNetwork: cfg.AllowPrivateNetwork, DialTimeout: 2 * time.Second, ResponseHeaderTimeout: 3 * time.Second})
	if err != nil {
		return nil, false, "inventory_unavailable"
	}
	defer client.CloseIdleConnections()
	endpoint := func(path string, args url.Values) *url.URL {
		dest := *u
		dest.Path = prefix + path
		dest.RawQuery = args.Encode()
		return &dest
	}
	// Generic Git does not store a vendor name. First probe a public API path
	// without a credential; a compatible JSON version reply is required before
	// we make the same-origin, read-only repo request. The npm URL itself
	// already explicitly identifies the Gitea package API.
	if kind == "genericgit" {
		raw, status, err := client.ReadCatalogGET(ctx, endpoint("/api/v1/version", nil), "")
		if err != nil || status != http.StatusOK {
			return nil, false, "inventory_unavailable"
		}
		var version struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &version) != nil || !giteaCatalogVersion.MatchString(version.Version) {
			return nil, false, "inventory_unavailable"
		}
	}
	upstream, auth, err := r.providerProxyConfig(ctx, id)
	if err != nil || upstream.BaseURL != base || upstream.AllowPrivateNetwork != cfg.AllowPrivateNetwork {
		return nil, false, "catalog_unavailable"
	}
	// Use the existing provisioned token and Gitea's API token convention.
	// Do not forward a header from the browser or expose the token in a URL.
	var token string
	if kind == "genericgit" && strings.HasPrefix(auth, "Basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
		if err != nil {
			return nil, false, "catalog_unavailable"
		}
		_, token, _ = strings.Cut(string(raw), ":")
		clear(raw)
	}
	if kind == "registry" && strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimPrefix(auth, "Bearer ")
	}
	if !safeCredentialValue(token) {
		return nil, false, "catalog_unavailable"
	}
	path := "/api/v1/user/repos"
	args := url.Values{"limit": {strconv.Itoa(perPage)}}
	if kind == "registry" {
		path = "/api/v1/packages/" + owner
		args.Set("type", "npm")
		// Packages support scoped server-side name filtering.
		if query != "" {
			args.Set("q", query)
		}
	}
	var items []string
	seen := make(map[string]bool)
	for page := 1; page <= 5; page++ {
		args.Set("page", strconv.Itoa(page))
		raw, status, err := client.ReadCatalogGET(ctx, endpoint(path, args), "token "+token)
		if err != nil || status != http.StatusOK {
			if status == 401 || status == 403 {
				return items, false, "catalog_access_denied"
			}
			return items, false, "catalog_unavailable"
		}
		var decoded []struct {
			FullName string `json:"full_name"`
			Name     string `json:"name"`
			Type     string `json:"type"`
		}
		if json.Unmarshal(raw, &decoded) != nil || decoded == nil {
			return items, false, "catalog_unavailable"
		}
		if len(decoded) == 0 {
			return items, true, ""
		}
		novel := 0
		for _, row := range decoded {
			name := row.FullName
			if kind == "registry" {
				if row.Type != "" && row.Type != "npm" {
					continue
				}
				name = row.Name
			}
			// Never republish an upstream echo of the configured token.
			if name == "" || strings.Contains(name, token) {
				continue
			}
			if !seen[name] {
				seen[name] = true
				novel++
				items = append(items, name)
			}
		}
		if novel == 0 {
			// Duplicate-only pages can happen for multiple package versions.
			// Keep paging, but stop at the fixed bound even if the server ignores page.
			continue
		}
	}
	return items, false, "too_many_resources"
}
