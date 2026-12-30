// PyPI wheel tests cover wheel filename resolution.
package resource_test

import (
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func TestResolvePyPIWheel(t *testing.T) {
	for _, tt := range []struct {
		method, path, query string
		allow               bool
	}{
		{"GET", "/simple/foo-bar/foo_bar-1.0-py3-none-any.whl", "", true},
		{"GET", "/packages/foo_bar-1.0-py3-none-any.whl", "", true},
		{"GET", "/packages/foo_bar-1.0.tar.gz", "", true},
		{"GET", "/packages/2f/a0/0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab/foo_bar-1.0-py3-none-any.whl", "", true},
		{"GET", "/packages/zz/a0/0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab/foo_bar-1.0-py3-none-any.whl", "", false},
		{"GET", "/packages/anything/foo_bar-1.0-py3-none-any.whl", "", false},
		{"HEAD", "/simple/foo-bar/foo_bar-1.0+local-2-py3-none-any.whl.metadata", "", true},
		{"GET", "/simple/foo-bar/another-1.0-py3-none-any.whl", "", false},
		{"GET", "/simple/foo-bar/foo_bar-bad.whl", "", false},
		{"GET", "/simple/foo-bar/cache/foo_bar-1.0-py3-none-any.whl", "", false},
		{"GET", "/simple/foo-bar/%2e/foo_bar-1.0-py3-none-any.whl", "", false},
		{"GET", "/simple/foo-bar/foo_bar-1.0-py3-none-any.whl", "extra=1", false},
		{"POST", "/simple/foo-bar/foo_bar-1.0-py3-none-any.whl", "", false},
		{"DELETE", "/simple/foo-bar/foo_bar-1.0-py3-none-any.whl", "", false},
	} {
		t.Run(tt.method+" "+tt.path+"?"+tt.query, func(t *testing.T) {
			got, action, err := resource.ResolveDriver("registry", "pypi", tt.method, tt.path, tt.query)
			if tt.allow {
				if err != nil || got != "foo-bar" || action != resource.PyPIFetch {
					t.Fatalf("got (%q, %q, %v), want foo-bar/pypi:fetch", got, action, err)
				}
			} else if err == nil || got != "" || action != "" {
				t.Fatalf("invalid wheel returned (%q, %q, %v)", got, action, err)
			}
		})
	}
}
