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
	return evaluatePoliciesDriver(req, kind, "", resolved, action, policies)
}

// evaluatePoliciesDriver threads the server-selected registry driver into pattern
// validation so a policy written for one ecosystem is validated with that
// ecosystem's grammar rather than npm's.
func evaluatePoliciesDriver(req Request, kind, driver string, resolved resource.Resource, action resource.Action, policies []Policy) Decision {
	decision := Decision{Reason: NoMatchingPolicy, Resource: resolved, Action: action}
	best := 0
	var matches []Policy
	for _, policy := range policies {
		if !policy.Enabled || policy.DeviceID != req.DeviceID || policy.ProviderID != req.ProviderID {
			continue
		}
		specificity, valid := matchPatternDriver(kind, driver, policy.ResourcePattern, resolved)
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
		if !valid || strings.TrimSpace(policy.ID) == "" || policy.MaxTTLSec < 0 || !validRoute(policy.RouteMode) {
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

// ValidResourcePattern uses the same grammar at persistence and authorization.
func ValidResourcePattern(kind, driver, pattern string) bool {
	_, valid := matchPatternDriver(kind, driver, pattern, "")
	return valid
}

func matchPattern(kind, pattern string, resolved resource.Resource) (int, bool) {
	return matchPatternDriver(kind, "", pattern, resolved)
}

func matchPatternDriver(kind, driver, pattern string, resolved resource.Resource) (int, bool) {
	if pattern == "" {
		return 0, false
	}
	if kind == "registry" && resource.IsModelDriver(driver) {
		if _, err := resource.ModelDownloadPath(driver, pattern, "main", "config.json"); err != nil {
			return 0, false
		}
		if string(resolved) == pattern {
			return 2, true
		}
		return 0, true
	}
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
	switch {
	case kind == "vaultdyn":
		// A dynamic-engine policy names a role, not a URL. Validate the resource
		// against the same grammar the lease path uses instead of inventing a
		// path shape the engine does not have.
		candidateRes, _, err := resource.ResolveVaultLease(candidate, resource.VaultLeaseIssue)
		if err != nil || string(candidateRes) != candidate {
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
	case kind == "genericgit":
		path += "/info/refs"
		query = "service=git-upload-pack"
	case kind == "registry" && driver == "pypi":
		// A PyPI policy names a project, which is addressed under /simple/<name>.
		path = "/simple/" + candidate
	case kind == "registry" && driver == "oci":
		// An OCI policy names a repository, addressed under /v2/<name>/manifests/.
		path = "/v2/" + candidate + "/manifests/hufu-pattern-check"
	case kind == "registry" && driver == "cargo":
		// A Cargo policy names a crate, addressed by the sparse-index path.
		path = cargoPatternPath(candidate)
	case kind == "registry" && driver == "maven":
		group, artifact, ok := strings.Cut(candidate, ":")
		if wildcard || !ok || group == "" || artifact == "" || strings.ContainsAny(group+artifact, ":/") {
			return 0, false
		}
		path = "/" + strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/1.0/" + artifact + "-1.0.pom"
	case kind == "registry" && driver == "nuget":
		if wildcard {
			return 0, false
		}
		path = "/v3-flatcontainer/" + candidate + "/index.json"
	case kind == "registry" && driver == "gems":
		if wildcard {
			return 0, false
		}
		path = "/info/" + candidate
	case kind == "registry" && driver == "composer":
		if wildcard {
			return 0, false
		}
		path = "/p2/" + candidate + ".json"
	case kind == "registry" && driver == "hex":
		if wildcard {
			return 0, false
		}
		path = "/packages/" + candidate
	}
	canonical, _, err := resource.ResolveDriver(kind, driver, "GET", path, query)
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
		case resource.NPMInstall, resource.NPMPublish, resource.GitPull, resource.GitPush,
			resource.PyPIFetch, resource.PyPIPublish,
			resource.CargoFetch, resource.CargoPublish,
			resource.OCIPull, resource.OCIPush,
			resource.MavenFetch, resource.MavenDeploy, resource.NuGetFetch, resource.NuGetPush,
			resource.GemsFetch, resource.GemsPush, resource.ComposerFetch, resource.HexFetch,
			resource.VaultLeaseIssue, resource.VaultLeaseRevoke, resource.ModelDownload:
			actions[value] = true
		default:
			return nil, false
		}
	}
	return actions, true
}

// cargoPatternPath builds the sparse-index address for a crate name so a policy
// pattern can be validated with the same grammar the resolver uses: short names
// use the fixed /1/, /2/, /3/ prefixes, longer names the /<2>/<2>/ form.
func cargoPatternPath(name string) string {
	switch len(name) {
	case 1:
		return "/1/" + name
	case 2:
		return "/2/" + name
	case 3:
		return "/3/" + name
	}
	return "/" + name[:2] + "/" + name[2:4] + "/" + name
}

func validRoute(mode string) bool {
	return mode == "proxy" || mode == "short_token" || mode == "vault_lease"
}
