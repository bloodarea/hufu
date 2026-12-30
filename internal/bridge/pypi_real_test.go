// Real PyPI verification: a real `pip` process resolves a package through the
// loopback bridge, which forwards to a local index that mimics the PEP 503
// simple API. This proves the driver's env wiring and path grammar agree with
// what pip actually requests, rather than what we assume it requests.
package bridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
)

// pypiSimpleIndex serves the minimal PEP 503 surface pip needs: a project page
// listing one wheel, plus the wheel itself.
func pypiSimpleIndex(t *testing.T, project string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/simple/"+project+"/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="` + strings.ReplaceAll(project, "-", "_") + `-0.0.1-py3-none-any.whl">wheel</a></body></html>`))
		case strings.HasSuffix(r.URL.Path, ".whl"):
			w.Header().Set("Content-Type", "application/octet-stream")
			// A minimal well-formed wheel name is enough; pip validates the filename
			// and then downloads it. The bytes are not unpacked in dry-run mode.
			_, _ = w.Write(wheelBytes())
		default:
			http.NotFound(w, r)
		}
	}))
}

// wheelBytes returns a tiny but structurally valid ZIP so pip's filename and
// hash checks do not reject the download outright.
func wheelBytes() []byte {
	return []byte("PK\x05\x06" + strings.Repeat("\x00", 18))
}

func TestPyPIRealPipThroughBridge(t *testing.T) {
	if _, err := exec.LookPath("pip"); err != nil {
		t.Skip("pip is unavailable on this host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	const project = "hufu-fixture-project"
	upstream := pypiSimpleIndex(t, project)
	defer upstream.Close()

	var hits atomic.Uint64
	// The forwarder rewrites the loopback request onto the fixture origin, the
	// same shape the tunnel forwarder implements in production.
	b, err := New(Config{
		ProviderID: "provider-1",
		Driver:     "pypi",
		TempDir:    t.TempDir(),
		Forwarder: forwarderFunc(func(_ context.Context, _ string, r *http.Request) (*http.Response, error) {
			hits.Add(1)
			target := *r.URL
			target.Scheme, target.Host = "http", strings.TrimPrefix(upstream.URL, "http://")
			req, e := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
			if e != nil {
				return nil, e
			}
			req.Header = r.Header.Clone()
			return upstream.Client().Do(req)
		}),
		Authorizer: AuthorizeFunc(func(_ context.Context, provider string, res resource.Resource, action resource.Action) bool {
			return provider == "provider-1" && res == project && action == resource.PyPIFetch
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	var env []string
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "PIP_") {
			env = append(env, item)
		}
	}
	env = append(env, "PIP_CONFIG_FILE="+os.DevNull, "PIP_NO_CACHE_DIR=1", "PIP_DISABLE_PIP_VERSION_CHECK=1",
		"PIP_TRUSTED_HOST=127.0.0.1", "PIP_INDEX_URL="+b.ClientURL("/simple"), "NO_PROXY=127.0.0.1")

	// `pip index versions` performs the simple-index lookup without installing,
	// which is exactly the boundary this driver owns: authorization and routing
	// of the metadata request. Installing is out of scope because a fixture wheel
	// is not a valid distribution.
	cmd := exec.CommandContext(ctx, "pip", "index", "versions", project)
	cmd.Env = env
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	// Do not print pip output: diagnostics may contain the capability-bearing URL.
	if err != nil || hits.Load() == 0 || !strings.Contains(string(output), "0.0.1") {
		t.Fatalf("pip did not resolve the fixture version: exit=%v forwarded=%d", err, hits.Load())
	}
	t.Logf("pip resolved fixture version 0.0.1 (%d requests forwarded)", hits.Load())
}
