// Resolvers for the registry ecosystems beyond npm, PyPI, Cargo and OCI.
//
// Each ecosystem has its own path grammar and its own verb pair. Nothing here
// aliases one registry's action onto another: the design forbids generalizing
// npm's behaviour, and the same rule applies to every driver added afterwards. A
// resolver returns the package the request addresses, which becomes the
// authorizable resource; it never derives a resource from a query string the
// client could forge.
package resource

import (
	"net/url"
	"strings"
)

// resolveMaven implements the Maven repository layout. Maven has no manifest
// path: an artifact is addressed by its coordinates in the path itself, so the
// resource is group:artifact rather than a bare name. A deploy (PUT) resolves to
// the same resource as a fetch of that artifact, keeping read and write on one
// grant target while still using distinct verbs.
func resolveMaven(method string, segments []string, query url.Values) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = MavenFetch
	case "PUT", "POST", "DELETE":
		action = MavenDeploy
	default:
		return "", "", ErrUnsupportedMethod
	}
	// Maven metadata and checksums are addressed under the artifact directory, so
	// they are part of the same resource rather than a separate grant.
	if len(query) > 0 {
		// A query string is not part of Maven's addressing; accept none so a
		// client cannot smuggle an alternate path through it.
		return "", "", ErrInvalidQuery
	}
	group, artifact, ok := mavenCoordinates(segments)
	if !ok {
		return "", "", ErrUnknownPath
	}
	return Resource(group + ":" + artifact), action, nil
}

// mavenCoordinates walks the layout /<group...>/<artifact>/<version>/<file>.
// The file name must belong to the artifact, otherwise a request could name one
// artifact in the path and another in the file name.
func mavenCoordinates(segments []string) (string, string, bool) {
	// Minimum shape: group(1) / artifact / version / file.
	if len(segments) < 4 {
		return "", "", false
	}
	file := segments[len(segments)-1]
	version := segments[len(segments)-2]
	artifact := segments[len(segments)-3]
	groupParts := segments[:len(segments)-3]
	if !validMavenGroup(groupParts) || !validMavenName(artifact) || !validMavenVersion(version) {
		return "", "", false
	}
	if !validMavenFile(file, artifact, version) {
		return "", "", false
	}
	return strings.Join(groupParts, "."), artifact, true
}

func validMavenGroup(parts []string) bool {
	if len(parts) == 0 || len(parts) > 8 {
		return false
	}
	for _, part := range parts {
		if !validMavenName(part) {
			return false
		}
	}
	return true
}

func validMavenName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".")
}

// validMavenVersion admits the version shapes Maven actually publishes, including
// SNAPSHOT variants, but no path separator or traversal sequence.
func validMavenVersion(version string) bool {
	if len(version) == 0 || len(version) > 128 {
		return false
	}
	if strings.Contains(version, "/") || strings.Contains(version, "\\") || strings.Contains(version, "..") {
		return false
	}
	for _, c := range version {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '+':
		default:
			return false
		}
	}
	return true
}

// validMavenFile ties the requested file to the artifact and version in the
// path, so /g/a/1.0/a-1.0.jar and its checksums resolve to one resource while a
// mismatched name is refused.
func validMavenFile(file, artifact, version string) bool {
	if strings.ContainsAny(file, "/\\") || strings.Contains(file, "..") {
		return false
	}
	// A snapshot version is published under a timestamped file name, so the file
	// binds to the artifact and the version stem rather than the full version.
	// 1.0-SNAPSHOT is served as artifact-1.0-20240101.120000-1.jar.
	//
	// normalizePath lowercases every segment before the resolver sees it, so the
	// marker arrives as "-snapshot" regardless of the publish case.
	stem := version
	for _, marker := range []string{"-snapshot", "-SNAPSHOT"} {
		if idx := strings.Index(stem, marker); idx >= 0 {
			stem = stem[:idx]
			break
		}
	}
	prefix := artifact + "-" + stem
	if !strings.HasPrefix(file, prefix) {
		return false
	}
	rest := file[len(prefix):]
	if rest == "" {
		return false
	}
	// After the prefix the remainder must start with either the extension
	// separator or a snapshot timestamp's separator; never a path fragment.
	return rest[0] == '.' || rest[0] == '-'
}

// resolveNuGet implements the NuGet v3 service index and the legacy v2 download
// path. The v3 protocol is split across service endpoints, so a fetch here
// addresses a package id; registration and flat-container paths carry the id as
// a segment.
func resolveNuGet(method string, segments []string) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = NuGetFetch
	case "PUT", "POST", "DELETE":
		action = NuGetPush
	default:
		return "", "", ErrUnsupportedMethod
	}
	// The service index is protocol bootstrap, not a package: it carries no
	// resource, so it cannot be granted as one.
	if len(segments) == 1 && (segments[0] == "index.json" || segments[0] == "") {
		return "", "", ErrUnknownPath
	}
	// v3 flat container: /v3-flatcontainer/<id>/<version>/<file>
	if len(segments) >= 3 && segments[0] == "v3-flatcontainer" {
		id := segments[1]
		if !validNuGetID(id) {
			return "", "", ErrUnknownPath
		}
		return Resource(strings.ToLower(id)), action, nil
	}
	// v3 registration: /registration5-gz-semver2/<id>/index.json
	if len(segments) >= 3 && strings.HasPrefix(segments[0], "registration") {
		id := segments[1]
		if !validNuGetID(id) {
			return "", "", ErrUnknownPath
		}
		return Resource(strings.ToLower(id)), action, nil
	}
	// v2 download: /download/<id>/<version>/<file>, or /package/<id>/<version>
	if len(segments) >= 2 && (segments[0] == "download" || segments[0] == "package") {
		id := segments[1]
		if !validNuGetID(id) {
			return "", "", ErrUnknownPath
		}
		return Resource(strings.ToLower(id)), action, nil
	}
	return "", "", ErrUnknownPath
}

// validNuGetID applies the package id grammar: letters, digits, '-' and '_' with
// no separator runs. NuGet ids are case-insensitive, so callers lowercase them
// before comparing.
func validNuGetID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	prevSep := false
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			prevSep = false
		case c == '-' || c == '_' || c == '.':
			if prevSep {
				return false
			}
			prevSep = true
		default:
			return false
		}
	}
	return !prevSep
}

// resolveGems implements the RubyGems.org API surface: the compact index
// (/versions, /info/<gem>, /names), the gemspec endpoint, and the legacy
// /gems/<file>.gem and /api/v1/gems push endpoints.
func resolveGems(method string, segments []string) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = GemsFetch
	case "POST", "PUT", "DELETE":
		action = GemsPush
	default:
		return "", "", ErrUnsupportedMethod
	}
	switch {
	case len(segments) == 1 && (segments[0] == "versions" || segments[0] == "names"):
		// Index files describe every gem, so they are not one gem's resource.
		return "", "", ErrUnknownPath
	case len(segments) == 2 && segments[0] == "info":
		if !validGemName(segments[1]) {
			return "", "", ErrUnknownPath
		}
		return Resource(segments[1]), action, nil
	case len(segments) == 3 && segments[0] == "quick" && segments[1] == "marshal.4.8" && strings.HasSuffix(segments[2], ".gemspec.rz"):
		if action != GemsFetch {
			return "", "", ErrUnsupportedMethod
		}
		name, ok := gemFromFile(strings.TrimSuffix(segments[2], ".gemspec.rz") + ".gem")
		if !ok {
			return "", "", ErrUnknownPath
		}
		return Resource(name), action, nil
	case len(segments) == 2 && segments[0] == "quick" && strings.HasPrefix(segments[1], "marshal.4.8"):
		// Bulk index: no single gem.
		return "", "", ErrUnknownPath
	case len(segments) == 2 && segments[0] == "gems":
		name, ok := gemFromFile(segments[1])
		if !ok {
			return "", "", ErrUnknownPath
		}
		return Resource(name), action, nil
	case len(segments) == 3 && segments[0] == "api" && segments[1] == "v2" && segments[2] == "rubygems":
		// The v2 API is not a gem address; refuse rather than invent one.
		return "", "", ErrUnknownPath
	case len(segments) >= 2 && segments[0] == "api" && segments[1] == "v1":
		// The push API names the gem in the request body, which the resolver
		// cannot read. It therefore refuses rather than inventing a resource a
		// client did not authorize.
		return "", "", ErrUnknownPath
	}
	return "", "", ErrUnknownPath
}

// gemFromFile reverses the platform suffix RubyGems appends, so
// nokogiri-1.16.0-x86_64-linux.gem resolves to the gem name alone.
func gemFromFile(file string) (string, bool) {
	if !strings.HasSuffix(file, ".gem") {
		return "", false
	}
	stem := strings.TrimSuffix(file, ".gem")
	// The file is <name>-<version>[-<platform>]. The version begins at the first
	// '-' followed by a digit, so the name is everything before that marker and
	// only that prefix is validated as a gem name.
	for idx := 0; idx < len(stem); idx++ {
		if stem[idx] == '-' && idx+1 < len(stem) && stem[idx+1] >= '0' && stem[idx+1] <= '9' {
			// Multiple version-like boundaries can name different gems. Never
			// guess the shorter name for a package with a digit after a dash.
			for j := idx + 1; j+1 < len(stem); j++ {
				if stem[j] == '-' && stem[j+1] >= '0' && stem[j+1] <= '9' {
					return "", false
				}
			}
			name := stem[:idx]
			if validGemName(name) {
				return name, true
			}
			return "", false
		}
	}
	return "", false
}

func validGemName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return !strings.HasPrefix(name, "-") && !strings.HasSuffix(name, "-")
}

// resolveComposer implements the Composer repository metadata paths used by a
// mirror: /packages.json, /p2/<vendor>/<package>.json and the provider includes.
// Composer has no push endpoint in this repository protocol, so only fetch
// resolves.
func resolveComposer(method string, segments []string) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = ComposerFetch
	default:
		return "", "", ErrUnsupportedMethod
	}
	if len(segments) == 1 && segments[0] == "packages.json" {
		return "", "", ErrUnknownPath
	}
	// /p2/<vendor>/<package>.json
	if len(segments) == 3 && segments[0] == "p2" {
		vendor, okVendor := validComposerPart(segments[1])
		pkg, okPackage := composerPackageFile(segments[2])
		if !okVendor || !okPackage {
			return "", "", ErrUnknownPath
		}
		return Resource(strings.ToLower(vendor + "/" + pkg)), action, nil
	}
	return "", "", ErrUnknownPath
}

func validComposerPart(part string) (string, bool) {
	if len(part) == 0 || len(part) > 128 {
		return "", false
	}
	for _, c := range part {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return "", false
		}
	}
	return part, true
}

func composerPackageFile(name string) (string, bool) {
	if !strings.HasSuffix(name, ".json") {
		return "", false
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(name, ".json"), "~dev")
	if len(stem) == 0 || len(stem) > 128 {
		return "", false
	}
	for _, c := range stem {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return "", false
		}
	}
	return stem, true
}

// resolveHex implements the Hex.pm repository layout used by rebar3 and mix:
// /tarballs/<name>-<version>.tar and the registry index files.
func resolveHex(method string, segments []string) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = HexFetch
	default:
		// Hex has no client-facing push path in this protocol; publishes go
		// through the Hex API which is not a repository mirror.
		return "", "", ErrUnsupportedMethod
	}
	switch {
	case len(segments) == 1 && (segments[0] == "names" || segments[0] == "versions"):
		return "", "", ErrUnknownPath
	case len(segments) == 2 && segments[0] == "tarballs":
		name, ok := hexFromTarball(segments[1])
		if !ok {
			return "", "", ErrUnknownPath
		}
		return Resource(name), action, nil
	case len(segments) == 2 && segments[0] == "packages":
		name := segments[1]
		if !validHexName(name) {
			return "", "", ErrUnknownPath
		}
		return Resource(name), action, nil
	}
	return "", "", ErrUnknownPath
}

// hexFromTarball splits <name>-<version>.tar. The version begins at the last
// '-' followed by a digit, so names containing '-' survive intact.
func hexFromTarball(file string) (string, bool) {
	if !strings.HasSuffix(file, ".tar") {
		return "", false
	}
	stem := strings.TrimSuffix(file, ".tar")
	for idx := len(stem) - 1; idx >= 0; idx-- {
		if stem[idx] == '-' && idx+1 < len(stem) && stem[idx+1] >= '0' && stem[idx+1] <= '9' {
			for j := 0; j+1 < idx; j++ {
				if stem[j] == '-' && stem[j+1] >= '0' && stem[j+1] <= '9' {
					return "", false
				}
			}
			name := stem[:idx]
			if validHexName(name) {
				return name, true
			}
			return "", false
		}
	}
	return "", false
}

func validHexName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}
