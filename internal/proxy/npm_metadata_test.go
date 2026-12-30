// NPM metadata proxy tests cover archive routes and metadata rewriting.
package proxy

import (
	"net/url"
	"testing"
)

func TestNPMArchiveRoute(t *testing.T) {
	base, err := url.Parse("https://registry.example/npm/repo")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, archive, want string }{
		{"same package", "https://registry.example/npm/repo/@scope/pkg/-/pkg-1.0.0.tgz", "/@scope/pkg/-/pkg-1.0.0.tgz"},
		{"encoded package", "https://registry.example/npm/repo/@scope%2fpkg/-/pkg-1.0.0.tgz", "/@scope/pkg/-/pkg-1.0.0.tgz"},
		{"Gitea versioned", "https://registry.example/npm/repo/%40scope%2Fpkg/-/1.0.0/pkg-1.0.0.tgz", "/@scope/pkg/-/1.0.0/pkg-1.0.0.tgz"},
		{"Gitea prerelease", "https://registry.example/npm/repo/@scope/pkg/-/1.0.0-alpha.1/pkg-1.0.0-alpha.1.tgz", "/@scope/pkg/-/1.0.0-alpha.1/pkg-1.0.0-alpha.1.tgz"},
		{"non-versioned folder", "https://registry.example/npm/repo/@scope/pkg/-/other/pkg.tgz", ""},
		{"extra nesting", "https://registry.example/npm/repo/@scope/pkg/-/1.0.0/extra/pkg.tgz", ""},
		{"default port", "https://registry.example:443/npm/repo/@scope/pkg/-/pkg.tgz", "/@scope/pkg/-/pkg.tgz"},
		{"other host", "https://elsewhere.example/npm/repo/@scope/pkg/-/pkg.tgz", ""},
		{"relative", "//registry.example/npm/repo/@scope/pkg/-/pkg.tgz", ""},
		{"other scheme", "http://registry.example/npm/repo/@scope/pkg/-/pkg.tgz", ""},
		{"other port", "https://registry.example:444/npm/repo/@scope/pkg/-/pkg.tgz", ""},
		{"userinfo", "https://user@registry.example/npm/repo/@scope/pkg/-/pkg.tgz", ""},
		{"wrong registry base", "https://registry.example/npm/repo2/@scope/pkg/-/pkg.tgz", ""},
		{"wrong scope", "https://registry.example/npm/repo/@other/pkg/-/pkg.tgz", ""},
		{"wrong package", "https://registry.example/npm/repo/@scope/other/-/pkg.tgz", ""},
		{"wrong suffix", "https://registry.example/npm/repo/@scope/pkg/-/pkg.zip", ""},
		{"query", "https://registry.example/npm/repo/@scope/pkg/-/pkg.tgz?signature=fixture", ""},
		{"fragment", "https://registry.example/npm/repo/@scope/pkg/-/pkg.tgz#anchor", ""},
		{"traversal", "https://registry.example/npm/repo/@scope/pkg/-/../other.tgz", ""},
		{"double encoding", "https://registry.example/npm/repo/@scope/pkg/-/%252e%252e.tgz", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := npmArchiveRoute(base, base.Path, "@scope/pkg", tt.archive); got != tt.want {
				t.Fatalf("route = %q, want %q", got, tt.want)
			}
		})
	}
}
