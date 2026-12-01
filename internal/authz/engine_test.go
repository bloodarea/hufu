// Acceptance tests use in-memory authoritative sources, proving fresh reads,
// strict evaluation order, read/write isolation and hostile request normalization.
package authz_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/resource"
)

type memorySource struct {
	kill     bool
	device   authz.Device
	provider authz.Provider
	policies []authz.Policy
	calls    []string
	fail     string
}

func (s *memorySource) KillSwitch(context.Context) (bool, error) {
	s.calls = append(s.calls, "meta")
	return s.kill, s.err("meta")
}
func (s *memorySource) Device(_ context.Context, _ string) (authz.Device, error) {
	s.calls = append(s.calls, "device")
	return s.device, s.err("device")
}
func (s *memorySource) Provider(_ context.Context, _ string) (authz.Provider, error) {
	s.calls = append(s.calls, "provider")
	return s.provider, s.err("provider")
}
func (s *memorySource) Policies(_ context.Context, deviceID, providerID string) ([]authz.Policy, error) {
	s.calls = append(s.calls, "policies")
	if deviceID != "device-1" || providerID != "provider-1" {
		return nil, errors.New("unexpected source scope")
	}
	return s.policies, s.err("policies")
}
func (s *memorySource) err(name string) error {
	if s.fail == name {
		return errors.New("source unavailable")
	}
	if s.fail == name+"-missing" {
		return authz.ErrNotFound
	}
	return nil
}

func fixture(kind, pattern, actions string) (*authz.Engine, *memorySource, authz.Request) {
	s := &memorySource{
		device:   authz.Device{ID: "device-1", Status: "active"},
		provider: authz.Provider{ID: "provider-1", Status: "active", Kind: kind},
		policies: []authz.Policy{policy("policy-1", pattern, actions)},
	}
	e := authz.NewEngine(s, s, s, s)
	e.Now = func() time.Time { return time.Unix(1000, 0) }
	req := authz.Request{DeviceID: "device-1", ProviderID: "provider-1", Method: "GET", RawPath: "/" + pattern}
	if kind == "genericgit" {
		req.RawPath += ".git/info/refs"
		req.RawQuery = "service=git-upload-pack"
	}
	return e, s, req
}
func policy(id, pattern, actions string) authz.Policy {
	return authz.Policy{ID: id, DeviceID: "device-1", ProviderID: "provider-1", ResourcePattern: pattern, ActionsJSON: actions, RouteMode: "proxy", MaxTTLSec: 3600, Enabled: true}
}
func assertDecision(t *testing.T, got authz.Decision, reason authz.ReasonCode) {
	t.Helper()
	if got.Reason != reason || got.Allowed != (reason == authz.Allow) {
		t.Fatalf("got %+v, want reason=%s allowed=%t", got, reason, reason == authz.Allow)
	}
	if !got.Allowed && (got.PolicyID != "" || got.RouteMode != "" || got.MaxTTLSec != 0) {
		t.Fatalf("deny leaked usable routing grant: %+v", got)
	}
}

func TestAcceptanceA_NPMInstallCannotPublish(t *testing.T) {
	e, _, req := fixture("registry", "@scope/pkg", `["npm:install"]`)
	assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	for _, method := range []string{"PUT", "POST", "DELETE"} {
		req.Method = method
		got := e.Evaluate(context.Background(), req)
		assertDecision(t, got, authz.NoMatchingPolicy)
		if got.Action != resource.NPMPublish {
			t.Fatalf("wrong action: %s", got.Action)
		}
	}
}

func TestAcceptanceB_GitPullCannotPush(t *testing.T) {
	e, _, req := fixture("genericgit", "owner/repo-a", `["git:pull"]`)
	assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	req.RawQuery = "service=git-receive-pack"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
	req.Method, req.RawPath, req.RawQuery = "POST", "/owner/repo-a.git/git-receive-pack", ""
	got := e.Evaluate(context.Background(), req)
	assertDecision(t, got, authz.NoMatchingPolicy)
	if got.Action != resource.GitPush {
		t.Fatalf("wrong action: %s", got.Action)
	}
}

func TestAcceptanceC_RepositoryIsolation(t *testing.T) {
	e, _, req := fixture("genericgit", "owner/repo-a", `["git:pull"]`)
	req.RawPath = "/owner/repo-b.git/info/refs"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
}

func TestAcceptanceD_ForgedHintsCannotElevate(t *testing.T) {
	e, _, req := fixture("npm", "@scope/pkg", `["npm:install"]`)
	req.Method = "PUT"
	req.Headers = http.Header{"X-Hufu-Action": {"read", "npm:install"}, "X-Hufu-Resource": {"@scope/pkg"}}
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
	e, _, req = fixture("genericgit", "owner/repo-a", `["git:pull"]`)
	req.RawPath = "/owner/repo-b.git/info/refs"
	req.Headers = http.Header{"X-Hufu-Resource": {"owner/repo-a"}, "X-Hufu-Action": {"git:pull"}}
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
}

func TestAcceptanceE_EncodedBypassNormalization(t *testing.T) {
	e, _, req := fixture("npm", "@scope/pkg", `["npm:install"]`)
	for _, path := range []string{"/@scope%2fpkg", "/@scope%252fPKG", "///@SCOPE//pkg", "/@scope%5cpkg", "/@scope/other/../pkg"} {
		req.RawPath = path
		assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	}
	for _, path := range []string{"/@scope/pkg/../other", "/@scope/pkg/%2e%2e/other", "/@scope/pkg%252f%252e%252e%252fother", "/@scope/pkg%5c..%5cother"} {
		req.RawPath = path
		got := e.Evaluate(context.Background(), req)
		assertDecision(t, got, authz.NoMatchingPolicy)
		if got.Resource != "@scope/other" {
			t.Fatalf("traversal not normalized: %+v", got)
		}
	}
	req.RawPath = "/%2e%2e/@scope/pkg"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.InvalidResource)
	e, _, req = fixture("genericgit", "owner/repo-a", `["git:pull"]`)
	req.RawPath = "/owner%2frepo-a.git/info/refs"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	req.RawPath = "/owner/repo-a.git/%252e%252e/repo-b.git/info/refs"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
}

func TestAcceptanceF_ActiveDeviceWithoutPoliciesDenied(t *testing.T) {
	e, s, req := fixture("npm", "pkg", `["npm:install"]`)
	s.policies = nil
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
}

func TestAcceptanceG_KillSwitchPrecedesAllChecks(t *testing.T) {
	e, s, req := fixture("npm", "pkg", `["npm:install"]`)
	s.kill, s.device.Status, s.provider.Status, s.fail = true, "revoked", "disabled", "device"
	req.RawPath = "/%xx"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.GlobalKillSwitch)
	if !reflect.DeepEqual(s.calls, []string{"meta"}) {
		t.Fatalf("kill switch order: %v", s.calls)
	}
	// Even missing later dependencies cannot override an active kill switch.
	e.Devices, e.Providers, e.Policies = nil, nil, nil
	assertDecision(t, e.Evaluate(context.Background(), req), authz.GlobalKillSwitch)
}

func TestAcceptanceH_InactiveAndExpiredDevicesDenied(t *testing.T) {
	for _, status := range []string{"paused", "revoked", "expired", "suspended", "", "ACTIVE"} {
		t.Run(status, func(t *testing.T) {
			e, s, req := fixture("npm", "pkg", `["npm:install"]`)
			s.device.Status = status
			assertDecision(t, e.Evaluate(context.Background(), req), authz.DeviceInactive)
			if !reflect.DeepEqual(s.calls, []string{"meta", "device"}) {
				t.Fatalf("inactive device did not short circuit: %v", s.calls)
			}
		})
	}
	for _, expiry := range []int64{-1, 999, 1000} {
		e, s, req := fixture("npm", "pkg", `["npm:install"]`)
		s.device.ExpiresAt = expiry
		assertDecision(t, e.Evaluate(context.Background(), req), authz.DeviceInactive)
	}
	for _, expiry := range []int64{0, 1001} {
		e, s, req := fixture("npm", "pkg", `["npm:install"]`)
		s.device.ExpiresAt = expiry
		assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	}
}

func TestAcceptanceI_FreshSourcesEveryRequest(t *testing.T) {
	e, s, req := fixture("npm", "pkg", `["npm:install"]`)
	for range 2 {
		assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	}
	wantCalls := []string{"meta", "device", "provider", "policies", "meta", "device", "provider", "policies"}
	if !reflect.DeepEqual(s.calls, wantCalls) {
		t.Fatalf("source rows were cached: %v", s.calls)
	}
	s.policies[0].Enabled = false
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
	s.policies[0].Enabled = true
	assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	s.policies[0].ActionsJSON = `["npm:publish"]`
	assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
	s.policies[0].ActionsJSON = `["npm:install"]`
	s.device.Status = "revoked"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.DeviceInactive)
	s.device.Status, s.provider.Status = "active", "disabled"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.ProviderInactive)
	s.provider.Status, s.provider.Kind = "active", "unsupported"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.InvalidResource)
	s.provider.Kind, s.kill = "npm", true
	assertDecision(t, e.Evaluate(context.Background(), req), authz.GlobalKillSwitch)
	s.kill = false
	assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
}

func TestEvaluationOrderAndSourceFailures(t *testing.T) {
	for _, tc := range []struct {
		fail  string
		want  authz.ReasonCode
		calls []string
	}{
		{"meta", authz.SourceError, []string{"meta"}},
		{"device", authz.SourceError, []string{"meta", "device"}},
		{"device-missing", authz.DeviceInactive, []string{"meta", "device"}},
		{"provider", authz.SourceError, []string{"meta", "device", "provider"}},
		{"provider-missing", authz.ProviderInactive, []string{"meta", "device", "provider"}},
		{"policies", authz.SourceError, []string{"meta", "device", "provider", "policies"}},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			e, s, req := fixture("npm", "pkg", `["npm:install"]`)
			s.fail = tc.fail
			assertDecision(t, e.Evaluate(context.Background(), req), tc.want)
			if !reflect.DeepEqual(s.calls, tc.calls) {
				t.Fatalf("calls=%v want=%v", s.calls, tc.calls)
			}
		})
	}
	e, s, req := fixture("npm", "pkg", `["npm:install"]`)
	s.provider.Status, req.RawPath = "disabled", "/%xx"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.ProviderInactive)
	s.provider.Status, s.calls = "active", nil
	assertDecision(t, e.Evaluate(context.Background(), req), authz.InvalidResource)
	if !reflect.DeepEqual(s.calls, []string{"meta", "device", "provider"}) {
		t.Fatalf("parser must precede policies: %v", s.calls)
	}
}

func TestNilDependenciesAndMismatchedIdentityDeny(t *testing.T) {
	var missing *authz.Engine
	assertDecision(t, missing.Evaluate(context.Background(), authz.Request{}), authz.SourceError)
	for _, which := range []string{"meta", "device", "provider", "policies", "context"} {
		e, _, req := fixture("npm", "pkg", `["npm:install"]`)
		ctx := context.Background()
		switch which {
		case "meta":
			e.Meta = nil
		case "device":
			e.Devices = nil
		case "provider":
			e.Providers = nil
		case "policies":
			e.Policies = nil
		case "context":
			ctx = nil
		}
		assertDecision(t, e.Evaluate(ctx, req), authz.SourceError)
	}
	e, s, req := fixture("npm", "pkg", `["npm:install"]`)
	s.device.ID = "another-device"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.DeviceInactive)
	s.device.ID, s.provider.ID = req.DeviceID, "another-provider"
	assertDecision(t, e.Evaluate(context.Background(), req), authz.ProviderInactive)
}
