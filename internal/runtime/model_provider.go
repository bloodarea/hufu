// Model downloads are read-only, repo-scoped and server-mediated. A signed
// upstream redirect is never returned to the client as a bearer capability.
package runtime

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/bloodarea/hufu/internal/proxy"
	"github.com/bloodarea/hufu/internal/resource"
)

const anonymousModelCredential = "{}"

func modelOrigin(driver string) string {
	switch driver {
	case "huggingface":
		return "https://huggingface.co"
	case "modelscope":
		return "https://www.modelscope.cn"
	default:
		return ""
	}
}

func validModelCredential(value string) bool {
	if len(value) == 0 || len(value) > 4096 {
		return false
	}
	for _, c := range value {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_', c == '-', c == '.', c == '~':
		default:
			return false
		}
	}
	return true
}

func modelProxyConfig(row providerCredentialRow, credential string, repo resource.Resource, action resource.Action) (proxy.Config, string, error) {
	driver := row.config.Driver
	if action != resource.ModelDownload {
		return proxy.Config{}, "", errProviderCredential
	}
	if _, err := resource.ModelDownloadPath(driver, string(repo), "main", "config.json"); err != nil {
		return proxy.Config{}, "", errProviderCredential
	}
	base, err := url.Parse(row.base)
	if err != nil || base == nil {
		return proxy.Config{}, "", errProviderCredential
	}
	// Production admin creation accepts only the fixed HTTPS origin. The same
	// isolated SQL fixtures used by the other registry E2Es can nominate IPv4
	// loopback via the internal, non-admin allow_private_network flag.
	fixture := row.config.AllowPrivateNetwork && base.Scheme == "http" && net.ParseIP(base.Hostname()).Equal(net.IPv4(127, 0, 0, 1))
	if row.base != modelOrigin(driver) && !fixture {
		return proxy.Config{}, "", errProviderCredential
	}
	if credential != anonymousModelCredential && !validModelCredential(credential) {
		return proxy.Config{}, "", errProviderCredential
	}
	cfg := proxy.Config{
		BaseURL:              row.base,
		AllowPrivateNetwork:  fixture,
		HideUpstreamLocation: true,
		RedirectGuard:        modelRedirectGuard(driver, base, repo),
	}
	if driver == "huggingface" && !fixture {
		cfg.RedirectAllowlist = []string{
			"https://us.aws.cdn.hf.co",
			"https://eu.aws.cdn.hf.co",
			"https://cdn-lfs.hf.co",
			"https://cdn-lfs-us-1.hf.co",
			"https://cas-bridge.xethub.hf.co",
		}
	}
	if credential == anonymousModelCredential {
		return cfg, "", nil
	}
	if driver == "modelscope" {
		cfg.ExtraHeaders = http.Header{"Cookie": {(&http.Cookie{Name: "m_session_id", Value: credential}).String()}}
		return cfg, "", nil
	}
	return cfg, "Bearer " + credential, nil
}

// Same-origin redirects can only address this repository, including the
// HF resolve-cache representation. An approved CDN hop is credential-free.
func modelRedirectGuard(driver string, origin *url.URL, repo resource.Resource) func(*url.URL, *url.URL) bool {
	return func(from, to *url.URL) bool {
		if to == nil || from == nil || to.User != nil || to.Opaque != "" || to.Fragment != "" {
			return false
		}
		serverOrigin := func(u *url.URL) bool {
			return u.Scheme == origin.Scheme && strings.EqualFold(u.Host, origin.Host)
		}
		if !serverOrigin(to) {
			// The proxy also requires the exact HTTPS CDN origin from the
			// allowlist and strips credentials before forwarding.
			return driver == "huggingface" && serverOrigin(from) && to.Scheme == "https" && to.Port() == ""
		}
		if !serverOrigin(from) || strings.Contains(to.EscapedPath(), "%") {
			return false
		}
		res, action, err := resource.ResolveDriver("registry", driver, http.MethodGet, to.EscapedPath(), to.RawQuery)
		if err == nil && action == resource.ModelDownload && res == repo && to.Path == from.Path {
			return true
		}
		if driver != "huggingface" {
			return false
		}
		// Resolve-cache may switch a branch to an immutable commit; the target
		// must be the same originally requested file, not only the same repo.
		originPath, ok := strings.CutPrefix(from.Path, "/"+string(repo)+"/resolve/")
		if !ok {
			return false
		}
		_, file, ok := strings.Cut(originPath, "/")
		return ok && resource.HuggingFaceModelCacheTarget(string(repo), file, to)
	}
}
