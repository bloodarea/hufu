// Registry driver resolution is authorization-sensitive: each ecosystem has its
// own path grammar and verbs, so a grant for one driver must never satisfy a
// request for another. These cases use the shapes observed against the real
// services (pypi.org/simple, index.crates.io, registry-1.docker.io/v2).
package resource_test

import (
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func TestResolvePyPIPaths(t *testing.T) {
	tests := []struct {
		name, method, path, query, want string
		action                          resource.Action
	}{
		{"simple index", "GET", "/simple/requests", "", "requests", resource.PyPIFetch},
		{"simple root form", "HEAD", "/simple/Requests/", "", "requests", resource.PyPIFetch},
		{"json api", "GET", "/pypi/requests/json", "", "requests", resource.PyPIFetch},
		// PEP 503 normalization: separators collapse and case folds, so these two
		// spellings cannot obtain independent authorizations.
		{"underscore alias", "GET", "/simple/Foo_Bar", "", "foo-bar", resource.PyPIFetch},
		{"dot alias", "GET", "/simple/foo.bar", "", "foo-bar", resource.PyPIFetch},
		{"case alias", "GET", "/simple/FOO---BAR", "", "foo-bar", resource.PyPIFetch},
		{"publish", "POST", "/legacy/newpkg", "", "newpkg", resource.PyPIPublish},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, action, err := resource.ResolveDriver("registry", "pypi", tt.method, tt.path, tt.query)
			if err != nil || string(got) != tt.want || action != tt.action {
				t.Fatalf("ResolveDriver(pypi) = (%q, %q, %v), want (%q, %q, nil)", got, action, err, tt.want, tt.action)
			}
		})
	}
}

func TestResolveCargoPaths(t *testing.T) {
	// Observed shapes from index.crates.io: "serde" is served at /se/rd/serde,
	// short names use the fixed /1/, /2/ and /3/ prefixes.
	tests := []struct{ path, want string }{
		{"/se/rd/serde", "serde"},
		{"/ab/cd/abcd", "abcd"},
		{"/3/a/abc", "abc"},
		{"/crates/serde/serde-1.0.0.crate", "serde"},
		{"/2/ab", "ab"},
		{"/1/a", "a"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got, action, err := resource.ResolveDriver("registry", "cargo", "GET", tt.path, "")
			if err != nil || string(got) != tt.want || action != resource.CargoFetch {
				t.Fatalf("ResolveDriver(cargo) = (%q, %q, %v), want (%q, fetch, nil)", got, action, err, tt.want)
			}
		})
	}
}

func TestResolveCargoRejectsPrefixMismatch(t *testing.T) {
	// The prefix segments are part of the index address; a request that names one
	// crate in the path while its prefix belongs to another must fail closed.
	for _, path := range []string{"/se/zz/serde", "/ab/cd/abzz", "/3/abcd", "/3/z/abc", "/crates/serde/foo-1.0.0.crate", "/2/abc", "/1/ab", "/se/rd/serde/1.0.0", "/config.json"} {
		if _, _, err := resource.ResolveDriver("registry", "cargo", "GET", path, ""); err == nil {
			t.Fatalf("%s resolved but its prefix or shape does not name one crate", path)
		}
	}
}

func TestResolveOCIPaths(t *testing.T) {
	tests := []struct {
		name, method, path, want string
		action                   resource.Action
	}{
		{"manifest pull", "GET", "/v2/library/hello-world/manifests/latest", "library/hello-world", resource.OCIPull},
		{"blob pull", "HEAD", "/v2/library/hello-world/blobs/sha256:deadbeef", "library/hello-world", resource.OCIPull},
		{"tags list", "GET", "/v2/library/hello-world/tags/list", "library/hello-world", resource.OCIPull},
		{"manifest push", "PUT", "/v2/library/hello-world/manifests/latest", "library/hello-world", resource.OCIPush},
		{"upload start", "POST", "/v2/library/hello-world/blobs/uploads/", "library/hello-world", resource.OCIPush},
		{"upload status is push-scoped", "GET", "/v2/library/hello-world/blobs/uploads/fixture", "library/hello-world", resource.OCIPush},
		{"distribution name separators", "GET", "/v2/acme.org/demo__example--app/tags/list", "acme.org/demo__example--app", resource.OCIPull},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, action, err := resource.ResolveDriver("registry", "oci", tt.method, tt.path, "")
			if err != nil || string(got) != tt.want || action != tt.action {
				t.Fatalf("ResolveDriver(oci) = (%q, %q, %v), want (%q, %q, nil)", got, action, err, tt.want, tt.action)
			}
		})
	}
}

func TestResolveOCIRejectsReadOnUpload(t *testing.T) {
	if _, _, err := resource.ResolveDriver("registry", "oci", "GET", "/v2/library/hello-world/blobs/uploads/", ""); err == nil {
		t.Fatalf("GET on an upload session resolved; reads must not reach push-only routes")
	}
}

func TestDriversDoNotBorrowEachOthersActions(t *testing.T) {
	// The same path must resolve differently per driver, proving the grammar is
	// selected by server metadata rather than by shape. /simple/requests is a PyPI
	// project; npm would read it as a package called "simple".
	pypiRes, pypiAction, pypiErr := resource.ResolveDriver("registry", "pypi", "GET", "/simple/requests", "")
	npmRes, npmAction, _ := resource.ResolveDriver("registry", "npm", "GET", "/simple/requests", "")
	if pypiErr != nil || npmAction != resource.NPMInstall {
		t.Fatalf("npm reading /simple/requests = (%q, %q, %v), want npm:install", npmRes, npmAction, pypiErr)
	}
	if pypiRes != "requests" {
		t.Fatalf("pypi resolved %q, want requests", pypiRes)
	}
	if npmRes != "simple" {
		t.Fatalf("npm resolved %q, want simple", npmRes)
	}
	if pypiAction == npmAction {
		t.Fatalf("pypi and npm produced the same action %q, which would let one grant satisfy the other", pypiAction)
	}
	if pypiAction != resource.PyPIFetch {
		t.Fatalf("pypi action = %q, want pypi:fetch", pypiAction)
	}
}

func TestUnknownDriverFailsClosed(t *testing.T) {
	if _, _, err := resource.ResolveDriver("registry", "unknown", "GET", "/simple/requests", ""); err == nil {
		t.Fatalf("an unknown registry driver resolved instead of failing closed")
	}
	// An empty driver on the registry kind is npm, the documented default.
	if _, action, err := resource.ResolveDriver("registry", "", "GET", "/pkg", ""); err != nil || action != resource.NPMInstall {
		t.Fatalf("empty driver = (%q, %v), want npm:install", action, err)
	}
}
