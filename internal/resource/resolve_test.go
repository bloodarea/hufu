// Tests exercise canonicalization before classification and fail-closed routing;
// no fixture contains credentials or relies on client-declared action hints.
package resource_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func TestResolveCanonicalRequests(t *testing.T) {
	tests := []struct {
		name, kind, method, path, query, wantResource string
		wantAction                                    resource.Action
	}{
		{"npm metadata", "npm", "GET", "/pkg", "", "pkg", resource.NPMInstall},
		{"registry alias head", "registry", "HEAD", "/@Scope/Pkg", "", "@scope/pkg", resource.NPMInstall},
		{"npm publish", "npm", "PUT", "/@scope/pkg", "", "@scope/pkg", resource.NPMPublish},
		{"npm post", "npm", "POST", "/pkg", "", "pkg", resource.NPMPublish},
		{"npm delete", "npm", "DELETE", "/pkg/-rev/1-abc", "", "pkg", resource.NPMPublish},
		{"tarball", "npm", "GET", "/pkg/-/pkg-1.0.tgz", "", "pkg", resource.NPMInstall},
		{"scoped tarball", "npm", "GET", "/@scope/pkg/-/pkg-1.0.tgz", "", "@scope/pkg", resource.NPMInstall},
		{"encoded scope", "npm", "GET", "/@scope%2fPKG", "", "@scope/pkg", resource.NPMInstall},
		{"double encoded scope", "npm", "GET", "/@scope%252fpkg", "", "@scope/pkg", resource.NPMInstall},
		{"backslash", "npm", "GET", "/@scope%5cpkg", "", "@scope/pkg", resource.NPMInstall},
		{"traversal changes package", "npm", "GET", "/@scope/allowed/%2e%2e/other", "", "@scope/other", resource.NPMInstall},
		{"slashes and dots", "npm", "GET", "///@SCOPE//./PKG//", "", "@scope/pkg", resource.NPMInstall},
		{"npm version", "npm", "GET", "/pkg/1.2.3", "", "pkg", resource.NPMInstall},
		{"npm scoped dist tag", "npm", "PUT", "/-/package/@scope%2fpkg/dist-tags/latest", "", "@scope/pkg", resource.NPMPublish},
		{"git discovery pull", "genericgit", "GET", "/Owner/Repo.git/info/refs", "service=git-upload-pack", "owner/repo", resource.GitPull},
		{"git discovery push", "genericgit", "HEAD", "/owner/repo.git/info/refs", "service=git-receive-pack", "owner/repo", resource.GitPush},
		{"git rpc pull", "genericgit", "POST", "/owner/repo.git/git-upload-pack", "", "owner/repo", resource.GitPull},
		{"git rpc push", "genericgit", "POST", "/owner/repo.git/git-receive-pack", "", "owner/repo", resource.GitPush},
		{"git encoded slashes", "genericgit", "POST", "//OWNER%2fREPO.GIT//git-receive-pack", "", "owner/repo", resource.GitPush},
		{"git traversal", "genericgit", "POST", "/owner/repo-a.git/%252e%252e/repo-b.git/git-upload-pack", "", "owner/repo-b", resource.GitPull},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, action, err := resource.Resolve(tt.kind, tt.method, tt.path, tt.query)
			if err != nil || string(got) != tt.wantResource || action != tt.wantAction {
				t.Fatalf("Resolve = (%q, %q, %v), want (%q, %q, nil)", got, action, err, tt.wantResource, tt.wantAction)
			}
		})
	}
}

func TestResolveRejectsUnknownAndAmbiguous(t *testing.T) {
	tests := []struct{ name, kind, method, path, query string }{
		{"unknown kind", "githubapp", "GET", "/owner/repo", ""},
		{"unknown method", "npm", "PATCH", "/pkg", ""},
		{"noncanonical method", "npm", "get", "/pkg", ""},
		{"empty", "npm", "GET", "", ""},
		{"absolute URL", "npm", "GET", "https://example.invalid/pkg", ""},
		{"root escape", "npm", "GET", "/%2e%2e/pkg", ""},
		{"encoded root escape", "npm", "GET", "/%252e%252e/pkg", ""},
		{"invalid escape", "npm", "GET", "/pkg%2", ""},
		{"decoded invalid escape", "npm", "GET", "/pkg%25bad%25", ""},
		{"nul", "npm", "GET", "/pkg%00", ""},
		{"fragment", "npm", "GET", "/pkg%23other", ""},
		{"embedded query", "npm", "GET", "/pkg%3fother", ""},
		{"unknown npm route", "npm", "GET", "/@scope/pkg/not/a/route", ""},
		{"wrong tarball extension", "npm", "GET", "/pkg/-/foo.zip", ""},
		{"invalid query", "npm", "GET", "/pkg", "x=%xx"},
		{"unknown git route", "genericgit", "GET", "/owner/repo.git/config", ""},
		{"missing service", "genericgit", "GET", "/owner/repo.git/info/refs", ""},
		{"unknown service", "genericgit", "GET", "/owner/repo.git/info/refs", "service=read"},
		{"duplicate service", "genericgit", "GET", "/owner/repo.git/info/refs", "service=git-upload-pack&service=git-receive-pack"},
		{"conflicting service", "genericgit", "POST", "/owner/repo.git/git-receive-pack", "service=git-upload-pack"},
		{"wrong rpc method", "genericgit", "GET", "/owner/repo.git/git-receive-pack", ""},
		{"extra git segment", "genericgit", "POST", "/owner/repo.git/git-upload-pack/extra", ""},
		{"resource query injection", "genericgit", "GET", "/owner/repo.git/info/refs", "service=git-upload-pack%26service=git-receive-pack"},
		{"overlong path", "npm", "GET", "/" + strings.Repeat("p", 8192), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolved, action, err := resource.Resolve(tt.kind, tt.method, tt.path, tt.query)
			if err == nil || resolved != "" || action != "" {
				t.Fatalf("must fail closed, got (%q, %q, %v)", resolved, action, err)
			}
		})
	}
}

func TestResolveEncodingDepthBound(t *testing.T) {
	encoded := "%2f"
	for range 9 {
		encoded = strings.ReplaceAll(encoded, "%", "%25")
	}
	_, _, err := resource.Resolve("npm", "GET", "/@scope"+encoded+"pkg", "")
	if !errors.Is(err, resource.ErrInvalidPath) {
		t.Fatalf("deep encoding must be rejected, got %v", err)
	}
}
