// Cross-driver isolation is a security boundary: one `registry` provider kind
// carries several ecosystems, so a grant written for npm must never authorize a
// PyPI, Cargo or OCI request on a provider configured for another driver.
package authz_test

import (
	"testing"

	"github.com/bloodarea/hufu/internal/authz"
)

func driverFixture(driver, pattern, actions string) (*authz.Engine, *memorySource, authz.Request) {
	s := &memorySource{
		device:   authz.Device{ID: "device-1", Status: "active"},
		provider: authz.Provider{ID: "provider-1", Status: "active", Kind: "registry", Driver: driver},
		policies: []authz.Policy{policy("policy-1", pattern, actions)},
	}
	e := authz.NewEngine(s, s, s, s)
	return e, s, authz.Request{DeviceID: "device-1", ProviderID: "provider-1", Method: "GET"}
}

func TestDriverGrantAllowsItsOwnRequest(t *testing.T) {
	e, _, req := driverFixture("pypi", "requests", `["pypi:fetch"]`)
	req.RawPath = "/simple/requests"
	decision := e.Evaluate(t.Context(), req)
	if !decision.Allowed {
		t.Fatalf("pypi grant for requests denied its own simple-index read: %v", decision.Reason)
	}
}

func TestNPMGrantCannotAuthorizeAnotherDriver(t *testing.T) {
	// The provider is a PyPI driver, so the npm verb in this policy is not a verb
	// this provider can serve; the request must be denied rather than matched.
	e, _, req := driverFixture("pypi", "requests", `["npm:install"]`)
	req.RawPath = "/simple/requests"
	decision := e.Evaluate(t.Context(), req)
	if decision.Allowed {
		t.Fatalf("an npm:install grant authorized a pypi:fetch request on a pypi provider")
	}
}

func TestNPMProviderCannotServePyPIPaths(t *testing.T) {
	// Same provider kind, npm driver: the PyPI path is a valid npm package name
	// shape, but the policy names one thing and the request resolves another, so
	// the exact-match rule must deny.
	e, _, req := driverFixture("npm", "requests", `["npm:install"]`)
	req.RawPath = "/simple/requests"
	decision := e.Evaluate(t.Context(), req)
	if decision.Allowed {
		t.Fatalf("npm provider allowed a path whose resolved resource is %q, not the granted one", decision.Resource)
	}
	if decision.Resource != "simple" {
		t.Fatalf("npm resolved %q, want the package form 'simple'", decision.Resource)
	}
}

func TestOCIGrantIsPerRepository(t *testing.T) {
	e, _, req := driverFixture("oci", "library/hello-world", `["oci:pull"]`)
	req.RawPath = "/v2/library/hello-world/manifests/latest"
	decision := e.Evaluate(t.Context(), req)
	if !decision.Allowed {
		t.Fatalf("oci pull grant denied its own manifest read: %v", decision.Reason)
	}
	// A different repository must not inherit the grant.
	req.RawPath = "/v2/library/other/manifests/latest"
	decision = e.Evaluate(t.Context(), req)
	if decision.Allowed {
		t.Fatalf("oci grant for one repository authorized another")
	}
}

func TestCargoGrantAndWriteSeparation(t *testing.T) {
	e, _, req := driverFixture("cargo", "serde", `["cargo:fetch"]`)
	req.RawPath = "/se/rd/serde"
	decision := e.Evaluate(t.Context(), req)
	if !decision.Allowed {
		t.Fatalf("cargo fetch grant denied its own index read: %v", decision.Reason)
	}
	// Read never implies write, on any ecosystem.
	req.Method = "PUT"
	decision = e.Evaluate(t.Context(), req)
	if decision.Allowed {
		t.Fatalf("cargo:fetch authorized a publish")
	}
}

func TestCargoGrantRequiresNamedResourceAndPolicy(t *testing.T) {
	for _, tc := range []struct{ name, pattern, id string }{
		{"missing resource", "", "policy-1"},
		{"missing audit identity", "serde", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, s, req := driverFixture("cargo", tc.pattern, `["cargo:fetch"]`)
			s.policies[0].ID = tc.id
			req.RawPath = "/se/rd/serde"
			assertDecision(t, e.Evaluate(t.Context(), req), authz.InvalidPolicy)
		})
	}
}

func TestModelGrantIsExactAndReadOnly(t *testing.T) {
	for _, driver := range []string{"huggingface", "modelscope"} {
		t.Run(driver, func(t *testing.T) {
			e, s, req := driverFixture(driver, "org/model", `["model:download"]`)
			prefix := "/"
			if driver == "modelscope" {
				prefix = "/models/"
			}
			req.RawPath = prefix + "org/model/resolve/main/config.json"
			assertDecision(t, e.Evaluate(t.Context(), req), authz.Allow)
			req.RawPath = prefix + "org/other/resolve/main/config.json"
			assertDecision(t, e.Evaluate(t.Context(), req), authz.NoMatchingPolicy)
			s.policies[0].ResourcePattern = "org/*"
			assertDecision(t, e.Evaluate(t.Context(), req), authz.InvalidPolicy)
		})
	}
}
