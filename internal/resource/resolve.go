// Resource normalization is authorization-sensitive: decode before recognizing
// any package, repository or action, and never infer writes from read methods.
package resource

import (
	"errors"
	"net/url"
	"strings"
)

// Resource is a canonical package identifier or owner/repository identifier.
type Resource string

// Action is an exact, explicit authorization action; there is no inheritance.
type Action string

const (
	NPMInstall Action = "npm:install"
	NPMPublish Action = "npm:publish"
	GitPull    Action = "git:pull"
	GitPush    Action = "git:push"
)

var (
	ErrUnsupportedKind   = errors.New("unsupported provider kind")
	ErrUnsupportedMethod = errors.New("unsupported HTTP method")
	ErrInvalidPath       = errors.New("invalid resource path")
	ErrInvalidQuery      = errors.New("invalid resource query")
	ErrUnknownPath       = errors.New("unknown resource path")
)

const maxInputBytes = 8192

// Resolve derives the resource and action exclusively from server-selected kind
// and the HTTP request. All failures return empty resource/action values.
func Resolve(kind string, method string, rawPath string, rawQuery string) (Resource, Action, error) {
	if kind != "npm" && kind != "registry" && kind != "genericgit" {
		return "", "", ErrUnsupportedKind
	}
	segments, err := normalizePath(rawPath)
	if err != nil {
		return "", "", err
	}
	if len(rawQuery) > maxInputBytes {
		return "", "", ErrInvalidQuery
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", "", ErrInvalidQuery
	}
	if kind == "genericgit" {
		return resolveGit(method, segments, query)
	}
	return resolveNPM(method, segments)
}

func normalizePath(raw string) ([]string, error) {
	if len(raw) == 0 || len(raw) > maxInputBytes || raw[0] != '/' {
		return nil, ErrInvalidPath
	}
	decoded := raw
	for rounds := 0; strings.Contains(decoded, "%"); rounds++ {
		if rounds == 8 {
			return nil, ErrInvalidPath
		}
		var err error
		decoded, err = url.PathUnescape(decoded)
		if err != nil {
			return nil, ErrInvalidPath
		}
	}
	for _, c := range decoded {
		if c <= ' ' || c >= 127 || c == '?' || c == '#' {
			return nil, ErrInvalidPath
		}
	}
	decoded = strings.ToLower(strings.ReplaceAll(decoded, "\\", "/"))
	var segments []string
	for _, segment := range strings.Split(decoded, "/") {
		switch segment {
		case "", ".":
			continue
		case "..":
			if len(segments) == 0 {
				return nil, ErrInvalidPath
			}
			segments = segments[:len(segments)-1]
		default:
			segments = append(segments, segment)
		}
	}
	if len(segments) == 0 {
		return nil, ErrUnknownPath
	}
	return segments, nil
}

func resolveNPM(method string, segments []string) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = NPMInstall
	case "PUT", "POST", "DELETE":
		action = NPMPublish
	default:
		return "", "", ErrUnsupportedMethod
	}
	// npm dist-tag routes place the package after /-/package/.
	distTags := len(segments) >= 2 && segments[0] == "-" && segments[1] == "package"
	if distTags {
		segments = segments[2:]
	}
	name, rest, ok := npmName(segments)
	if !ok {
		return "", "", ErrUnknownPath
	}
	if distTags {
		if len(rest) == 1 && rest[0] == "dist-tags" || len(rest) == 2 && rest[0] == "dist-tags" && validSegment(rest[1]) {
			return Resource(name), action, nil
		}
		return "", "", ErrUnknownPath
	}
	switch {
	case len(rest) == 0:
		return Resource(name), action, nil
	case len(rest) == 2 && rest[0] == "-" && validSegment(rest[1]) && strings.HasSuffix(rest[1], ".tgz"):
		return Resource(name), action, nil
	case len(rest) == 2 && rest[0] == "-rev" && validSegment(rest[1]) && action == NPMPublish:
		return Resource(name), action, nil
	case len(rest) == 1 && validSegment(rest[0]) && action == NPMInstall:
		// Package version or dist-tag metadata.
		return Resource(name), action, nil
	default:
		return "", "", ErrUnknownPath
	}
}

func npmName(segments []string) (string, []string, bool) {
	if len(segments) == 0 {
		return "", nil, false
	}
	if strings.HasPrefix(segments[0], "@") {
		if len(segments) < 2 || !validSegment(strings.TrimPrefix(segments[0], "@")) || !validSegment(segments[1]) {
			return "", nil, false
		}
		return segments[0] + "/" + segments[1], segments[2:], true
	}
	if !validSegment(segments[0]) || segments[0] == "-" {
		return "", nil, false
	}
	return segments[0], segments[1:], true
}

func resolveGit(method string, segments []string, query url.Values) (Resource, Action, error) {
	if len(segments) < 3 || !validSegment(segments[0]) {
		return "", "", ErrUnknownPath
	}
	repo := strings.TrimSuffix(segments[1], ".git")
	if !validSegment(repo) {
		return "", "", ErrUnknownPath
	}
	var service string
	switch {
	case len(segments) == 4 && segments[2] == "info" && segments[3] == "refs":
		if method != "GET" && method != "HEAD" {
			return "", "", ErrUnsupportedMethod
		}
		values := query["service"]
		if len(values) != 1 {
			return "", "", ErrInvalidQuery
		}
		service = values[0]
	case len(segments) == 3 && (segments[2] == "git-upload-pack" || segments[2] == "git-receive-pack"):
		if method != "POST" {
			return "", "", ErrUnsupportedMethod
		}
		service = segments[2]
		if values, exists := query["service"]; exists && (len(values) != 1 || values[0] != service) {
			return "", "", ErrInvalidQuery
		}
	default:
		return "", "", ErrUnknownPath
	}
	var action Action
	switch service {
	case "git-upload-pack":
		action = GitPull
	case "git-receive-pack":
		action = GitPush
	default:
		return "", "", ErrInvalidQuery
	}
	return Resource(segments[0] + "/" + repo), action, nil
}

func validSegment(segment string) bool {
	if segment == "" || segment == "." || segment == ".." {
		return false
	}
	for _, c := range segment {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
