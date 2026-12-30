// Tests the resolvers added for Maven, NuGet, RubyGems, Composer and Hex. Each
// ecosystem has its own grammar, so these tests pin the shapes that must resolve
// and the shapes that must be refused rather than accepted loosely.
package resource

import "testing"

func TestResolveMavenCoordinates(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		method string
		want   Resource
		action Action
	}{
		{"fetch a jar", "/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar", "GET", "org.apache.commons:commons-lang3", MavenFetch},
		{"fetch the pom", "/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.pom", "GET", "org.apache.commons:commons-lang3", MavenFetch},
		{"fetch a checksum", "/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar.sha1", "GET", "org.apache.commons:commons-lang3", MavenFetch},
		{"snapshot", "/com/example/app/1.0-SNAPSHOT/app-1.0-20240101.120000-1.jar", "GET", "com.example:app", MavenFetch},
		{"deploy", "/com/example/app/1.0/app-1.0.jar", "PUT", "com.example:app", MavenDeploy},
	}
	for _, tc := range cases {
		res, action, err := ResolveDriver("registry", "maven", tc.method, tc.path, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res != tc.want || action != tc.action {
			t.Fatalf("%s: got %q/%q, want %q/%q", tc.name, res, action, tc.want, tc.action)
		}
	}
}

// The file name is bound to the artifact in the path: a request must not name
// one artifact in the directory and another in the file.
func TestResolveMavenRefusesMismatchedFile(t *testing.T) {
	for _, path := range []string{
		"/com/example/app/1.0/other-1.0.jar",
		"/com/example/app/1.0/app-2.0.jar",
		"/com/example/app/1.0/../../etc/passwd",
		"/com/example/app/1.0/",
	} {
		if _, _, err := ResolveDriver("registry", "maven", "GET", path, ""); err == nil {
			t.Fatalf("path %q resolved but must be refused", path)
		}
	}
}

func TestResolveMavenRefusesQuery(t *testing.T) {
	if _, _, err := ResolveDriver("registry", "maven", "GET", "/com/example/app/1.0/app-1.0.jar", "x=1"); err == nil {
		t.Fatalf("a query string was accepted")
	}
}

func TestResolveNuGetPaths(t *testing.T) {
	cases := []struct {
		path   string
		want   Resource
		action Action
	}{
		{"/v3-flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg", "newtonsoft.json", NuGetFetch},
		{"/registration5-gz-semver2/newtonsoft.json/index.json", "newtonsoft.json", NuGetFetch},
		{"/download/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg", "newtonsoft.json", NuGetFetch},
		{"/package/Newtonsoft.Json/13.0.1", "newtonsoft.json", NuGetFetch},
	}
	for _, tc := range cases {
		res, action, err := ResolveDriver("registry", "nuget", "GET", tc.path, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		// NuGet ids are case-insensitive, so the resource is normalized.
		if res != tc.want || action != tc.action {
			t.Fatalf("%s: got %q/%q", tc.path, res, action)
		}
	}
	if _, _, err := ResolveDriver("registry", "nuget", "PUT", "/v3-flatcontainer/x/1.0/x.1.0.nupkg", ""); err != nil {
		t.Fatalf("an upload path must resolve to the push verb: %v", err)
	}
}

// The service index is protocol bootstrap, not a package, so it must not become
// a grantable resource.
func TestResolveNuGetRefusesServiceIndex(t *testing.T) {
	for _, path := range []string{"/index.json", "/"} {
		if _, _, err := ResolveDriver("registry", "nuget", "GET", path, ""); err == nil {
			t.Fatalf("path %q resolved but carries no package", path)
		}
	}
}

func TestResolveGemsPaths(t *testing.T) {
	cases := []struct {
		path string
		want Resource
	}{
		{"/info/rails", "rails"},
		{"/quick/Marshal.4.8/rails-7.1.0.gemspec.rz", "rails"},
		{"/gems/rails-7.1.0.gem", "rails"},
		{"/gems/nokogiri-1.16.0-x86_64-linux.gem", "nokogiri"},
		{"/gems/activesupport-7.1.0.gem", "activesupport"},
	}
	for _, tc := range cases {
		res, action, err := ResolveDriver("registry", "gems", "GET", tc.path, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		if res != tc.want || action != GemsFetch {
			t.Fatalf("%s: got %q/%q", tc.path, res, action)
		}
	}
}

// A bulk index covers every gem, so it cannot be a single gem's grant.
func TestResolveGemsRefusesBulkIndex(t *testing.T) {
	for _, path := range []string{"/versions", "/names", "/specs.4.8", "/api/v1/gems", "/gems/rails-2factor-1.0.gem"} {
		if _, _, err := ResolveDriver("registry", "gems", "GET", path, ""); err == nil {
			t.Fatalf("path %q resolved but is not one gem", path)
		}
	}
}

func TestResolveComposerPackages(t *testing.T) {
	res, action, err := ResolveDriver("registry", "composer", "GET", "/p2/symfony/console.json", "")
	if err != nil {
		t.Fatalf("composer p2: %v", err)
	}
	if res != "symfony/console" || action != ComposerFetch {
		t.Fatalf("got %q/%q", res, action)
	}
	// A Composer mirror is read-only, so a write verb has no action and must be
	// refused at resolution rather than granted as fetch.
	if _, _, err := ResolveDriver("registry", "composer", "PUT", "/p2/symfony/console.json", ""); err == nil {
		t.Fatalf("a PUT was accepted for a read-only driver")
	}
}

func TestResolveHexTarballs(t *testing.T) {
	res, action, err := ResolveDriver("registry", "hex", "GET", "/tarballs/phoenix-1.7.10.tar", "")
	if err != nil {
		t.Fatalf("hex tarball: %v", err)
	}
	if res != "phoenix" || action != HexFetch {
		t.Fatalf("got %q/%q", res, action)
	}
	// A dash inside the name must survive, because the version starts at the
	// last dash followed by a digit.
	if res, _, err := ResolveDriver("registry", "hex", "GET", "/tarballs/ecto-sql-3.11.1.tar", ""); err != nil || res != "ecto-sql" {
		t.Fatalf("hyphenated name: got %q, err=%v", res, err)
	}
	if _, _, err := ResolveDriver("registry", "hex", "GET", "/names", ""); err == nil {
		t.Fatalf("hex index resolved but is not one package")
	}
}

// Every new driver must reject a path that belongs to another driver, otherwise
// a grant for one ecosystem would authorize another's addresses.
func TestNewDriversRefuseForeignPaths(t *testing.T) {
	foreign := map[string]string{
		"maven":    "/simple/requests/",
		"nuget":    "/tarballs/phoenix-1.7.10.tar",
		"gems":     "/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar",
		"composer": "/v3-flatcontainer/newtonsoft.json/13.0.1/x.nupkg",
		"hex":      "/p2/symfony/console.json",
	}
	for driver, path := range foreign {
		if res, action, err := ResolveDriver("registry", driver, "GET", path, ""); err == nil {
			t.Fatalf("%s accepted %q as %q/%q", driver, path, res, action)
		}
	}
}

func TestComposerDevPackageUsesSamePermission(t *testing.T) {
	res, action, err := ResolveDriver("registry", "composer", "GET", "/p2/acme/tool~dev.json", "")
	if err != nil || res != "acme/tool" || action != ComposerFetch {
		t.Fatalf("dev metadata resolved to %q/%q, err=%v", res, action, err)
	}
}
