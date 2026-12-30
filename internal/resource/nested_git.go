// Nested Git resolution maps repository paths to exact namespace resources.
package resource

import (
	"net/url"
	"strings"
)

// Nested Git namespaces use a bounded exact path, with no broadening of
// existing owner/* grants. Do not normalize the names: the authorization
// resource must refer to the same project spelled in the outgoing request.
func resolveNestedGit(method, path string, query url.Values) (Resource, Action, error) {
	if !strings.HasPrefix(path, "/") {
		return "", "", ErrUnknownPath
	}
	segments := strings.Split(path[1:], "/")
	cut := len(segments) - 1
	if cut < 3 {
		return "", "", ErrUnknownPath
	}
	if segments[cut] == "refs" && segments[cut-1] == "info" {
		cut--
	}
	if cut < 3 || cut > 12 {
		return "", "", ErrUnknownPath
	}
	for i, part := range segments[:cut] {
		if !validSegment(strings.ToLower(part)) || len(part) > 255 || i < cut-1 && strings.HasSuffix(strings.ToLower(part), ".git") {
			return "", "", ErrUnknownPath
		}
	}
	if len(query) > 1 || (len(query) == 1 && !query.Has("service")) {
		return "", "", ErrInvalidQuery
	}
	// Reuse the existing Smart HTTP method/query checks. Substitute synthetic
	// names only in that validation, never in the authorized resource.
	check := append([]string{"owner", "repo"}, segments[cut:]...)
	if _, action, err := resolveGit(method, check, query); err != nil {
		return "", "", err
	} else {
		repo := strings.TrimSuffix(segments[cut-1], ".git")
		if !validSegment(strings.ToLower(repo)) {
			return "", "", ErrUnknownPath
		}
		return Resource(strings.Join(segments[:cut-1], "/") + "/" + repo), action, nil
	}
}
