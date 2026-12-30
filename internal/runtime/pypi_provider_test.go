// PyPI provider tests cover project-boundary redirect guards.
package runtime

import (
	"net/url"
	"testing"
)

func TestPyPIRedirectGuardKeepsProjectBoundary(t *testing.T) {
	origin, err := url.Parse("https://index.example.test/root/")
	if err != nil {
		t.Fatal(err)
	}
	guard := pypiRedirectGuard(origin, "my-pkg")
	for _, tt := range []struct {
		url   string
		allow bool
	}{
		{"https://index.example.test/root/simple/my-pkg/", true},
		{"https://index.example.test/root/simple/my-pkg/my_pkg-1.0-py3-none-any.whl", true},
		{"https://index.example.test/root/simple/my-pkg/other-1.0-py3-none-any.whl", false},
		{"https://index.example.test/root/simple/other/", false},
		{"https://index.example.test/rooted/simple/my-pkg/", false},
		{"https://index.example.test/root/simple/my-pkg/../my-pkg/", false},
		{"https://index.example.test/root/simple/my-pkg/%2e/", false},
		{"https://other.example.test/root/simple/my-pkg/", false},
	} {
		t.Run(tt.url, func(t *testing.T) {
			target, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			if got := guard(origin, target); got != tt.allow {
				t.Fatalf("guard = %t, want %t", got, tt.allow)
			}
		})
	}
}
