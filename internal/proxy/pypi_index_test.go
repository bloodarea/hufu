// PyPI index tests cover rewriting managed artifacts and preserving other links.
package proxy

import (
	"net/url"
	"strings"
	"testing"
)

func TestPyPIIndexRewritesOnlyManagedSameProviderArtifacts(t *testing.T) {
	page, err := url.Parse("https://repo.example.test/private/simple/demo/")
	if err != nil {
		t.Fatal(err)
	}
	filename := "demo-1.0-py3-none-any.whl"
	html := "<html><a href='https://repo.example.test/private/packages/" + filename + "#sha256=abc'>demo</a>" +
		"<a href='https://files.pythonhosted.org/packages/" + filename + "'>external</a>" +
		"<a href='https://repo.example.test/packages/" + filename + "'>outside prefix</a>" +
		"<a href='http://repo.example.test/private/packages/" + filename + "'>downgrade</a>" +
		"<a href='https://repo.example.test/private/packages/other-1.0-py3-none-any.whl'>other project</a></html>"
	out, err := rewritePyPIIndex([]byte(html), "text/html", page, "/private", "demo")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"../../packages/" + filename + "#sha256=abc", "https://files.pythonhosted.org/packages/" + filename,
		"https://repo.example.test/packages/" + filename, "http://repo.example.test/private/packages/" + filename,
		"https://repo.example.test/private/packages/other-1.0-py3-none-any.whl"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing %q in transformed index", want)
		}
	}
}
