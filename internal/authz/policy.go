// Policy matching is deliberately small: canonical exact names or a complete
// owner/scope prefix with one terminal wildcard. Never union conflicting grants.
package authz

import (
	"encoding/json"
	"maps"
	"strings"

	"github.com/bloodarea/hufu/internal/resource"
)

func evaluatePolicies(req Request, kind string, resolved resource.Resource, action resource.Action, policies []Policy) Decision {
	decision := Decision{Reason: NoMatchingPolicy, Resource: resolved, Action: action}
	best := 0
	var matches []Policy
	for _, policy := range policies {
		if !policy.Enabled || policy.DeviceID != req.DeviceID || policy.ProviderID != req.ProviderID {
			continue
		}
		specificity, valid := matchPattern(kind, policy.ResourcePattern, resolved)
		if !valid {
			decision.Reason = InvalidPolicy
			return decision
		}
		if specificity == 0 || specificity < best {
			continue
		}
		if specificity > best {
			best, matches = specificity, nil
		}
		matches = append(matches, policy)
	}
	var selected Policy
	var selectedActions map[resource.Action]bool
	for i, policy := range matches {
		actions, valid := actionSet(policy.ActionsJSON)
		if !valid || policy.MaxTTLSec < 0 || !validRoute(policy.RouteMode) {
			decision.Reason = InvalidPolicy
			return decision
		}
		if i == 0 {
			selected, selectedActions = policy, actions
			continue
		}
		if !maps.Equal(selectedActions, actions) || selected.RouteMode != policy.RouteMode || selected.MaxTTLSec != policy.MaxTTLSec {
			decision.Reason = AmbiguousPolicy
			return decision
		}
		if policy.ID < selected.ID {
			selected = policy
		}
	}
	if len(matches) == 0 || !selectedActions[action] {
		return decision
	}
	decision.Allowed, decision.Reason = true, Allow
	decision.PolicyID, decision.RouteMode, decision.MaxTTLSec = selected.ID, selected.RouteMode, selected.MaxTTLSec
	return decision
}

func matchPattern(kind, pattern string, resolved resource.Resource) (int, bool) {
	candidate := pattern
	wildcard := strings.HasSuffix(pattern, "/*")
	if wildcard {
		prefix := strings.TrimSuffix(pattern, "/*")
		if strings.Contains(prefix, "/") {
			return 0, false
		}
		candidate = prefix + "/hufu-wildcard-check"
	}
	if strings.Contains(candidate, "*") {
		return 0, false
	}
	path, query := "/"+candidate, ""
	if kind == "genericgit" {
		path += "/info/refs"
		query = "service=git-upload-pack"
	}
	canonical, _, err := resource.Resolve(kind, "GET", path, query)
	if err != nil || string(canonical) != candidate {
		return 0, false
	}
	if wildcard {
		prefix := strings.TrimSuffix(pattern, "*")
		suffix, ok := strings.CutPrefix(string(resolved), prefix)
		if ok && suffix != "" && !strings.Contains(suffix, "/") {
			return 1, true
		}
		return 0, true
	}
	if string(resolved) == pattern {
		return 2, true
	}
	return 0, true
}

func actionSet(raw string) (map[resource.Action]bool, bool) {
	// RawMessage prevents null elements from becoming zero-value strings.
	var entries []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &entries); err != nil || entries == nil {
		return nil, false
	}
	actions := make(map[resource.Action]bool, len(entries))
	for _, entry := range entries {
		var value resource.Action
		if string(entry) == "null" || json.Unmarshal(entry, &value) != nil {
			return nil, false
		}
		switch value {
		case resource.NPMInstall, resource.NPMPublish, resource.GitPull, resource.GitPush:
			actions[value] = true
		default:
			return nil, false
		}
	}
	return actions, true
}

func validRoute(mode string) bool {
	return mode == "proxy" || mode == "short_token" || mode == "vault_lease"
}
