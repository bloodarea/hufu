// Redirect-scope tests verify that managed Git requests cannot cross their authorized resource boundary.
package runtime

import (
	"github.com/bloodarea/hufu/internal/resource"
	"net/http"
	"net/url"
	"testing"
)

func TestGitProxyRedirectStaysWithinGrant(t *testing.T) {
	const base = "https://example.invalid/git"
	guard := gitProxyRedirectGuard(base, http.MethodGet, "team/project", resource.GitPull)
	for _, c := range []struct {
		path    string
		allowed bool
	}{
		{"/git/team/project.git/info/refs?service=git-upload-pack", true},
		{"/git/team/project/info/refs?service=git-upload-pack", true},
		{"/git/team/other/info/refs?service=git-upload-pack", false},
		{"/git/team/project/info/refs?service=git-receive-pack", false},
		{"/team/project/info/refs?service=git-upload-pack", false},
	} {
		u, err := url.Parse("https://example.invalid" + c.path)
		if err != nil {
			t.Fatal(err)
		}
		if guard(nil, u) != c.allowed {
			t.Fatalf("guard result incorrect for %s", c.path)
		}
	}
	target, _ := url.Parse(base + "/team/project/git-receive-pack")
	if gitProxyRedirectGuard(base, http.MethodPost, "team/project", resource.GitPush)(nil, target) {
		t.Fatal("POST redirect accepted")
	}
}
