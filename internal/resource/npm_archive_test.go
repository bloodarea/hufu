// NPM archive tests cover scoped, read-only versioned archive resolution.
package resource_test

import (
	"net/http"
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func TestNPMVersionedArchiveIsScopedAndReadOnly(t *testing.T) {
	const archive = "/@scope%2fpkg/-/1.0.0-beta.1/pkg-1.0.0-beta.1.tgz"
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		name, action, err := resource.ResolveDriver("registry", "npm", method, archive, "")
		if err != nil || name != "@scope/pkg" || action != resource.NPMInstall {
			t.Fatalf("%s: resource=%s action=%s error=%v", method, name, action, err)
		}
	}
	for _, method := range []string{http.MethodDelete, http.MethodPost, http.MethodPut} {
		if _, _, err := resource.ResolveDriver("registry", "npm", method, archive, ""); err == nil {
			t.Fatalf("%s accepted a versioned archive route", method)
		}
	}
}
