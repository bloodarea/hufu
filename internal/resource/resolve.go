// Resource normalization is authorization-sensitive: decode before recognizing
// any package, repository or action, and never infer writes from read methods.
package resource

import (
	"errors"
	"net/url"
	"regexp"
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

	// Registry ecosystems other than npm each get their own exact verbs. The
	// design forbids generalizing npm behaviour across registries, so these are
	// never aliased to npm:* and a policy that grants npm:install cannot reach
	// a PyPI or OCI request.
	PyPIFetch    Action = "pypi:fetch"
	PyPIPublish  Action = "pypi:publish"
	CargoFetch   Action = "cargo:fetch"
	CargoPublish Action = "cargo:publish"
	OCIPull      Action = "oci:pull"
	OCIPush      Action = "oci:push"

	// Maven, NuGet and RubyGems follow the same rule: one exact verb pair per
	// ecosystem, never an alias onto another registry's verbs.
	MavenFetch    Action = "maven:fetch"
	MavenDeploy   Action = "maven:deploy"
	NuGetFetch    Action = "nuget:fetch"
	NuGetPush     Action = "nuget:push"
	GemsFetch     Action = "gems:fetch"
	GemsPush      Action = "gems:push"
	ComposerFetch Action = "composer:fetch"
	HexFetch      Action = "hex:fetch"

	// A dynamic engine does not proxy a resource: it issues a short-lived
	// credential for a role. The two verbs are explicit and non-inheriting, so a
	// grant to request a lease never implies the right to revoke someone else's.
	VaultLeaseIssue  Action = "vault:lease_issue"
	VaultLeaseRevoke Action = "vault:lease_revoke"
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
	return ResolveDriver(kind, "", method, rawPath, rawQuery)
}

// ResolveDriver is the registry-aware entry point. One `registry` provider kind
// covers several ecosystems whose path grammars and verbs differ, so the driver
// is server-selected metadata (never client input) and each driver resolves only
// its own grammar. A registry provider with no driver fails closed instead of
// silently borrowing npm's rules.
func ResolveDriver(kind string, driver string, method string, rawPath string, rawQuery string) (Resource, Action, error) {
	// oauth2git is the same Git Smart HTTP surface as genericgit; only the
	// credential refresh differs, so it shares the resource grammar.
	if kind == "oauth2git" {
		kind = "genericgit"
	}
	if kind != "npm" && kind != "registry" && kind != "genericgit" {
		return "", "", ErrUnsupportedKind
	}
	if kind == "vaultdyn" {
		return "", "", ErrUnsupportedKind
	}
	if kind == "registry" && driver == "" {
		driver = "npm"
	}
	// A driver only makes sense for registry. The legacy `npm` kind is admitted
	// with an empty or npm driver so callers that predate the split keep working.
	if driver != "" && driver != "npm" && kind != "registry" {
		return "", "", ErrUnsupportedKind
	}
	if kind == "registry" && IsModelDriver(driver) {
		return resolveModel(driver, method, rawPath, rawQuery)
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
		res, action, err := resolveGit(method, segments, query)
		if err == ErrUnknownPath {
			return resolveNestedGit(method, rawPath, query)
		}
		return res, action, err
	}
	// A dynamic engine is not addressed by HTTP path at all: the runtime issues
	// leases through a control call, and the resource is the role. Resolving a
	// URL here would invent a grammar the engine does not have, so it fails closed
	// and the lease path builds the resource explicitly.
	if kind == "vaultdyn" {
		return "", "", ErrUnsupportedKind
	}
	if kind == "registry" {
		switch driver {
		case "npm":
			return resolveNPM(method, segments)
		case "pypi":
			return resolvePyPI(method, rawPath, segments, rawQuery)
		case "cargo":
			return resolveCargo(method, segments, query)
		case "oci":
			return resolveOCI(method, segments)
		case "maven":
			return resolveMaven(method, segments, query)
		case "nuget":
			return resolveNuGet(method, segments)
		case "gems":
			return resolveGems(method, segments)
		case "composer":
			return resolveComposer(method, segments)
		case "hex":
			return resolveHex(method, segments)
		default:
			return "", "", ErrUnsupportedKind
		}
	}
	return resolveNPM(method, segments)
}

// ResolveVaultLease builds the resource/action pair for a dynamic engine. The
// resource is the bound role, and the action is one of the two lease verbs; an
// unknown verb fails closed. This is the only entry point for vaultdyn, because
// it has no URL grammar.
func ResolveVaultLease(role string, action Action) (Resource, Action, error) {
	if !validSegment(role) {
		return "", "", ErrInvalidPath
	}
	if action != VaultLeaseIssue && action != VaultLeaseRevoke {
		return "", "", ErrUnsupportedMethod
	}
	return Resource(role), action, nil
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

var npmArchiveVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[a-z0-9-]+(\.[a-z0-9-]+)*)?(\+[a-z0-9-]+(\.[a-z0-9-]+)*)?$`)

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
	case len(rest) == 3 && rest[0] == "-" && action == NPMInstall &&
		len(rest[1]) <= 128 && npmArchiveVersion.MatchString(rest[1]) && validSegment(rest[2]) && strings.HasSuffix(rest[2], ".tgz"):
		// Gitea versions may place the release before the archive filename.
		return Resource(name), NPMInstall, nil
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

// resolvePyPI implements the PEP 503/691 simple-index grammar plus the JSON API.
// Project names are normalized per PEP 503 (lowercase, runs of -_. collapse to a
// single hyphen) so "Foo_Bar" and "foo-bar" cannot obtain two authorizations.
func resolvePyPI(method, rawPath string, segments []string, rawQuery string) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = PyPIFetch
	case "PUT", "POST", "DELETE":
		action = PyPIPublish
	default:
		return "", "", ErrUnsupportedMethod
	}
	if segments[0] == "packages" {
		if action != PyPIFetch {
			return "", "", ErrUnsupportedMethod
		}
		if rawQuery == "" && strings.EqualFold(rawPath, "/"+strings.Join(segments, "/")) {
			if project, ok := pypiPackageArtifact(segments); ok {
				return project, PyPIFetch, nil
			}
		}
		return "", "", ErrUnknownPath
	}
	// /simple/<project>/ is a read-only index.
	if len(segments) >= 1 && segments[0] == "simple" {
		if action != PyPIFetch {
			return "", "", ErrUnsupportedMethod
		}
		if len(segments) == 1 {
			return "", "", ErrUnknownPath
		}
		if len(segments) > 3 {
			return "", "", ErrUnknownPath
		}
		name, ok := pypiProject(segments[1])
		if !ok {
			return "", "", ErrUnknownPath
		}
		if len(segments) == 3 {
			if action != PyPIFetch {
				return "", "", ErrUnsupportedMethod
			}
			if rawQuery != "" || !strings.EqualFold(rawPath, "/"+strings.Join(segments, "/")) ||
				!pypiProjectWheel(name, segments[2]) {
				return "", "", ErrUnknownPath
			}
		}
		return Resource(name), action, nil
	}
	// /pypi/<project>/json — the documented JSON API.
	if len(segments) == 3 && segments[0] == "pypi" && segments[2] == "json" {
		if action != PyPIFetch {
			return "", "", ErrUnsupportedMethod
		}
		name, ok := pypiProject(segments[1])
		if !ok {
			return "", "", ErrUnknownPath
		}
		return Resource(name), action, nil
	}
	// Internal wire route: runtime independently validates the form before use.
	if len(segments) == 2 && segments[0] == "legacy" && method == "POST" && rawQuery == "" {
		project, ok := pypiProject(segments[1])
		if ok && rawPath == "/legacy/"+project {
			return Resource(project), PyPIPublish, nil
		}
	}
	return "", "", ErrUnknownPath
}

// pypiProjectWheel admits only a PEP 427 wheel (or its PEP 658 metadata)
// under the project owning the wheel's distribution component. This never
// changes the registry origin or authorizes an arbitrary download path.
func pypiProjectWheel(project, filename string) bool {
	wheel := strings.TrimSuffix(filename, ".metadata")
	if !strings.HasSuffix(wheel, ".whl") {
		return false
	}
	fields := strings.Split(strings.TrimSuffix(wheel, ".whl"), "-")
	if len(fields) != 5 && len(fields) != 6 {
		return false
	}
	for i, field := range fields {
		if i == 1 {
			public, local, hasLocal := strings.Cut(field, "+")
			if !validSegment(public) || hasLocal && !validSegment(local) {
				return false
			}
			continue
		}
		if !validSegment(field) {
			return false
		}
	}
	if fields[1][0] < '0' || fields[1][0] > '9' ||
		len(fields) == 6 && (fields[2][0] < '0' || fields[2][0] > '9') {
		return false
	}
	name, ok := pypiProject(fields[0])
	return ok && name == project
}

// pypiProject normalizes a PEP 503 project name.
func pypiProject(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 512 {
		return "", false
	}
	var b strings.Builder
	dash := false
	for _, c := range raw {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
			dash = false
		case c >= 'A' && c <= 'Z':
			b.WriteRune(c + ('a' - 'A'))
			dash = false
		case c == '-' || c == '_' || c == '.':
			if !dash {
				b.WriteByte('-')
				dash = true
			}
		default:
			return "", false
		}
	}
	normalized := strings.Trim(b.String(), "-")
	if normalized == "" {
		return "", false
	}
	return normalized, true
}

// resolveCargo implements the sparse-index grammar used by the registry protocol:
// /config.json, and /<a>/<b>/<name> or /<prefix>/<name> crate metadata. Download
// URLs come from config.json's `dl` field and are not proxied through this path.
var cargoArchiveVersion = regexp.MustCompile(`^[0-9]+[.][0-9]+[.][0-9]+([-][0-9A-Za-z.-]+)?([+][0-9A-Za-z.-]+)?$`)

func resolveCargo(method string, segments []string, query url.Values) (Resource, Action, error) {
	if method == "PUT" && len(segments) == 5 && strings.Join(segments[:4], "/") == "api/v1/crates/new" && validCrateName(segments[4]) && len(query) == 0 {
		return Resource(segments[4]), CargoPublish, nil
	}
	if method != "GET" && method != "HEAD" {
		return "", "", ErrUnsupportedMethod
	}
	action := CargoFetch
	if len(segments) == 1 && segments[0] == "config.json" {
		return "", "", ErrUnknownPath
	}
	if len(segments) == 3 && segments[0] == "crates" {
		name, file := segments[1], segments[2]
		version := strings.TrimSuffix(strings.TrimPrefix(file, name+"-"), ".crate")
		if action != CargoFetch || len(query) != 0 || !validCrateName(name) || file != name+"-"+version+".crate" || !cargoArchiveVersion.MatchString(version) {
			return "", "", ErrUnknownPath
		}
		return Resource(name), action, nil
	}
	crate, ok := cargoCrate(segments)
	if !ok {
		return "", "", ErrUnknownPath
	}
	return Resource(crate), action, nil
}

// cargoCrate accepts the sparse-index path shapes. Per the registry protocol:
// 1-char names live at /1/<name>, 2-char at /2/<name>, 3-char at /3/<a>/<name>,
// and longer names at /<first2>/<chars3-4>/<name>. Prefix segments are part of
// the address, so they must agree with the crate name.
func cargoCrate(segments []string) (string, bool) {
	switch len(segments) {
	case 2:
		name := segments[1]
		if !validCrateName(name) {
			return "", false
		}
		switch len(name) {
		case 1:
			if segments[0] != "1" {
				return "", false
			}
		case 2:
			if segments[0] != "2" {
				return "", false
			}
		default:
			return "", false
		}
		return name, true
	case 3:
		name := segments[2]
		if !validCrateName(name) {
			return "", false
		}
		if segments[0] == "3" {
			// Three-character crate: /3/<name>
			if len(name) != 3 || segments[1] != name[:1] {
				return "", false
			}
			return name, true
		}
		// Four or more characters: /<first2>/<next2>/<name>
		if len(name) < 4 || len(segments[0]) != 2 || len(segments[1]) != 2 {
			return "", false
		}
		if segments[0] != name[:2] || segments[1] != name[2:4] {
			return "", false
		}
		return name, true
	default:
		// Version files come from config.json's `dl` host, not the index.
		return "", false
	}
}

func validCrateName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// resolveOCI implements the OCI Distribution Spec v2 API. A resource is the
// repository name; manifests, blobs and referrers of that repository all map to
// it, so one grant covers a repository rather than an individual digest.
func resolveOCI(method string, segments []string) (Resource, Action, error) {
	var action Action
	switch method {
	case "GET", "HEAD":
		action = OCIPull
	case "PUT", "POST", "PATCH", "DELETE":
		action = OCIPush
	default:
		return "", "", ErrUnsupportedMethod
	}
	if len(segments) < 3 || segments[0] != "v2" {
		return "", "", ErrUnknownPath
	}
	verb := segments[len(segments)-2]
	name := segments[1 : len(segments)-2]
	last := segments[len(segments)-1]
	if verb == "uploads" {
		if len(name) < 2 || name[len(name)-1] != "blobs" {
			return "", "", ErrUnknownPath
		}
		name = name[:len(name)-1]
	}
	switch verb {
	case "manifests", "blobs", "tags", "referrers", "uploads":
		if len(name) == 0 || !validOCIRepository(name) {
			return "", "", ErrUnknownPath
		}
		if verb == "tags" && last != "list" {
			return "", "", ErrUnknownPath
		}
		if verb == "uploads" && method == "GET" {
			action = OCIPush // upload status is not a public blob read
		}
		if (verb == "uploads" || verb == "blobs" && last == "uploads") && action != OCIPush {
			return "", "", ErrUnsupportedMethod
		}
		return Resource(strings.Join(name, "/")), action, nil
	default:
		return "", "", ErrUnknownPath
	}
}

// validOCIRepository applies the Distribution Spec name grammar: path components are
// lowercase alphanumerics separated by dots, underscores or dashes.
func validOCIRepository(segments []string) bool {
	if len(segments) == 0 || len(strings.Join(segments, "/")) > 255 {
		return false
	}
	for _, segment := range segments {
		if !ociRepositoryComponent.MatchString(segment) {
			return false
		}
	}
	return true
}

var ociRepositoryComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:[.]|__?|-+)[a-z0-9]+)*$`)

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
