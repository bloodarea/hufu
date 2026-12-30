// PyPI downloads can follow redirects only within the authorized project's
// fetch surface on the configured origin.
package runtime

import (
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/bloodarea/hufu/internal/resource"
)

func pypiRedirectGuard(origin *url.URL, project resource.Resource) func(*url.URL, *url.URL) bool {
	prefix := strings.TrimSuffix(path.Clean("/"+strings.TrimLeft(origin.Path, "/")), "/")
	return func(_, target *url.URL) bool {
		if target == nil || project == "" || target.Scheme != origin.Scheme ||
			!strings.EqualFold(target.Host, origin.Host) || target.User != nil ||
			target.Opaque != "" || target.Fragment != "" || target.ForceQuery ||
			target.EscapedPath() != target.Path {
			return false
		}
		route, ok := strings.CutPrefix(target.Path, prefix)
		if !ok || route == "" || route[0] != '/' {
			return false
		}
		canonical := path.Clean(route)
		if route != canonical && route != canonical+"/" {
			return false
		}
		got, action, err := resource.ResolveDriver("registry", "pypi", http.MethodGet, route, target.RawQuery)
		return err == nil && action == resource.PyPIFetch && got == project
	}
}
