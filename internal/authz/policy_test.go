// Policy tests lock down canonical patterns, exact-first selection, explicit
// JSON actions and order-independent fail-closed handling of conflicting rules.
package authz_test

import (
	"context"
	"testing"

	"github.com/bloodarea/hufu/internal/authz"
)

func TestExactPolicyShadowsWildcard(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		e, s, req := fixture("npm", "@scope/pkg", `["npm:install"]`)
		wildcard := policy("wildcard", "@scope/*", `["npm:install","npm:publish"]`)
		exact := s.policies[0]
		s.policies = []authz.Policy{wildcard, exact}
		if reverse {
			s.policies[0], s.policies[1] = s.policies[1], s.policies[0]
		}
		got := e.Evaluate(context.Background(), req)
		assertDecision(t, got, authz.Allow)
		if got.PolicyID != exact.ID {
			t.Fatalf("exact did not win: %+v", got)
		}
		req.Method = "PUT"
		assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
	}
}

func TestSingleSegmentWildcard(t *testing.T) {
	for _, tc := range []struct {
		kind, pattern, path, query string
		want                       authz.ReasonCode
	}{
		{"npm", "@scope/*", "/@scope/pkg", "", authz.Allow},
		{"npm", "@scope/*", "/@scope/other", "", authz.Allow},
		{"npm", "@scope/*", "/@scope2/pkg", "", authz.NoMatchingPolicy},
		{"npm", "@scope/*", "/unscoped", "", authz.NoMatchingPolicy},
		{"genericgit", "owner/*", "/owner/repo.git/info/refs", "service=git-upload-pack", authz.Allow},
		{"genericgit", "owner/*", "/owner2/repo.git/info/refs", "service=git-upload-pack", authz.NoMatchingPolicy},
	} {
		t.Run(tc.kind+tc.path, func(t *testing.T) {
			e, _, req := fixture(tc.kind, tc.pattern, `["npm:install","git:pull"]`)
			req.RawPath, req.RawQuery = tc.path, tc.query
			assertDecision(t, e.Evaluate(context.Background(), req), tc.want)
		})
	}
}

func TestAmbiguousPoliciesDenyRegardlessOfSourceOrder(t *testing.T) {
	for _, specificity := range []string{"exact", "wildcard"} {
		for _, conflict := range []string{"action", "action-set", "route", "ttl"} {
			for _, reverse := range []bool{false, true} {
				t.Run(specificity+"/"+conflict+"/"+map[bool]string{false: "forward", true: "reverse"}[reverse], func(t *testing.T) {
					e, s, req := fixture("npm", "@scope/pkg", `["npm:install"]`)
					first := s.policies[0]
					if specificity == "wildcard" {
						first.ResourcePattern = "@scope/*"
					}
					second := first
					second.ID = "policy-2"
					switch conflict {
					case "action":
						second.ActionsJSON = `["npm:publish"]`
					case "action-set":
						// Both rules allow this request, but their full sets differ.
						second.ActionsJSON = `["npm:install","npm:publish"]`
					case "route":
						second.RouteMode = "short_token"
					case "ttl":
						second.MaxTTLSec = 60
					}
					s.policies = []authz.Policy{first, second}
					if reverse {
						s.policies[0], s.policies[1] = s.policies[1], s.policies[0]
					}
					assertDecision(t, e.Evaluate(context.Background(), req), authz.AmbiguousPolicy)
				})
			}
		}
	}
}

func TestIdenticalPoliciesChooseDeterministically(t *testing.T) {
	e, s, req := fixture("npm", "pkg", `["npm:install"]`)
	first, second := s.policies[0], s.policies[0]
	first.ID, second.ID = "a", "b"
	s.policies = []authz.Policy{second, first}
	got := e.Evaluate(context.Background(), req)
	assertDecision(t, got, authz.Allow)
	if got.PolicyID != "a" || got.RouteMode != "proxy" || got.MaxTTLSec != 3600 {
		t.Fatalf("unstable selected policy or lost route/TTL: %+v", got)
	}
}

func TestActionsMustBeVerbatimJSONArrayMembers(t *testing.T) {
	for _, actions := range []string{`[]`, `["npm:publish"]`, `["git:pull"]`, `["git:push"]`} {
		t.Run(actions, func(t *testing.T) {
			e, _, req := fixture("npm", "pkg", actions)
			assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
		})
	}
	for _, actions := range []string{`["npm:publish","npm:install"]`, `["npm:install","npm:install"]`} {
		e, _, req := fixture("npm", "pkg", actions)
		assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
	}
	for _, actions := range []string{``, `null`, `{}`, `"npm:install"`, `[null]`, `[1]`, `[""]`, `["npm:install",null]`, `["npm:install"] []`, `["npm:install",]`} {
		t.Run("invalid/"+actions, func(t *testing.T) {
			e, _, req := fixture("npm", "pkg", actions)
			assertDecision(t, e.Evaluate(context.Background(), req), authz.InvalidPolicy)
		})
	}
}

func TestInvalidPolicyJSONUnknownActionAndRouteDeny(t *testing.T) {
	for _, tc := range []struct{ name, actions, route string }{
		{"malformed-json", `["npm:install",]`, "proxy"},
		{"non-string-array", `["npm:install",1]`, "proxy"},
		{"non-array-json", `{"npm:install":true}`, "proxy"},
		{"unknown-action", `["npm:install","unknown:action"]`, "proxy"},
		{"read-alias", `["read"]`, "proxy"},
		{"write-alias", `["write"]`, "proxy"},
		{"wildcard-action", `["*"]`, "proxy"},
		{"prefix-wildcard-action", `["npm:*"]`, "proxy"},
		{"uppercase-action", `["NPM:INSTALL"]`, "proxy"},
		{"padded-action", `["npm:install "]`, "proxy"},
		{"invalid-route", `["npm:install"]`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, s, req := fixture("npm", "pkg", tc.actions)
			s.policies[0].RouteMode = tc.route
			assertDecision(t, e.Evaluate(context.Background(), req), authz.InvalidPolicy)
		})
	}
}

func TestEquivalentActionSetsIgnoreArrayOrderAndDuplicates(t *testing.T) {
	e, s, req := fixture("npm", "pkg", `["npm:install","npm:publish"]`)
	second := s.policies[0]
	second.ID = "policy-2"
	second.ActionsJSON = `["npm:publish","npm:install","npm:install"]`
	s.policies = append(s.policies, second)
	assertDecision(t, e.Evaluate(context.Background(), req), authz.Allow)
}

func TestPolicyScopeEnabledAndCanonicalPattern(t *testing.T) {
	for _, which := range []string{"device", "provider", "disabled"} {
		e, s, req := fixture("npm", "pkg", `["npm:install"]`)
		switch which {
		case "device":
			s.policies[0].DeviceID = "another-device"
		case "provider":
			s.policies[0].ProviderID = "another-provider"
		case "disabled":
			s.policies[0].Enabled = false
		}
		assertDecision(t, e.Evaluate(context.Background(), req), authz.NoMatchingPolicy)
	}
	for _, pattern := range []string{"*", "**", "@scope/**", "@scope/pkg*", "@scope/*/pkg", "@scope/", "@SCOPE/pkg", "@scope%2fpkg", "@scope/pkg/../pkg", "@scope/[a-z]", "pkg*"} {
		t.Run(pattern, func(t *testing.T) {
			e, s, req := fixture("npm", "@scope/pkg", `["npm:install"]`)
			s.policies[0].ResourcePattern = pattern
			assertDecision(t, e.Evaluate(context.Background(), req), authz.InvalidPolicy)
		})
	}
	for _, which := range []string{"route", "ttl"} {
		e, s, req := fixture("npm", "pkg", `["npm:install"]`)
		if which == "route" {
			s.policies[0].RouteMode = "unknown"
		} else {
			s.policies[0].MaxTTLSec = -1
		}
		assertDecision(t, e.Evaluate(context.Background(), req), authz.InvalidPolicy)
	}
}
