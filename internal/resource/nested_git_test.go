// Nested Git tests cover exact namespace matching.
package resource_test

import (
	"net/http"
	"testing"

	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/resource"
)

func TestNestedGitExactNamespace(t *testing.T) {
	for _, kind := range []string{"genericgit", "oauth2git"} {
		path := "/group/SubGroup/repo.git/info/refs"
		got, action, err := resource.Resolve(kind, http.MethodGet, path, "service=git-upload-pack")
		if err != nil || got != "group/SubGroup/repo" || action != resource.GitPull {
			t.Fatalf("%s: %q %q %v", kind, got, action, err)
		}
	}
	if !authz.ValidResourcePattern("genericgit", "", "group/SubGroup/repo") ||
		authz.ValidResourcePattern("genericgit", "", "group/SubGroup/*") {
		t.Fatal("nested namespace must be explicitly and exactly granted")
	}
	for _, path := range []string{
		"/group/Sub%47roup/repo.git/info/refs", "/group//SubGroup/repo.git/info/refs",
		"/group/entry.git/extra/repo.git/info/refs", "/group/SubGroup/repo.git/archive",
	} {
		if _, _, err := resource.Resolve("genericgit", http.MethodGet, path, "service=git-upload-pack"); err == nil {
			t.Fatalf("ambiguous or unsupported nested path accepted: %q", path)
		}
	}
}
