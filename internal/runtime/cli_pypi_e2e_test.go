// Verifies native pip through both production binaries using a local
// authenticated PEP 503 index and a generated synthetic wheel.
package runtime

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/resource"
)

func verifyCLIPyPI(t *testing.T, db *sql.DB, device, hufu string, args, env []string) {
	t.Helper()
	if _, err := exec.LookPath("pip"); err != nil {
		t.Log("PyPI native pip verification skipped: pip unavailable")
		return
	}
	const packageName = "hufu-pypi-fixture"
	const wheelName = "hufu_pypi_fixture-1.0.0-py3-none-any.whl"
	const token = "synthetic-cli-pypi-read"
	var wheel bytes.Buffer
	z := zip.NewWriter(&wheel)
	const info = "hufu_pypi_fixture-1.0.0.dist-info"
	files := map[string]string{
		"hufu_pypi_fixture/__init__.py": "FIXTURE = 'installed by native pip'\n",
		info + "/METADATA":              "Metadata-Version: 2.1\nName: hufu-pypi-fixture\nVersion: 1.0.0\n",
		info + "/WHEEL":                 "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
	}
	var records []string
	for name, data := range files {
		hash := sha256.Sum256([]byte(data))
		records = append(records, fmt.Sprintf("%s,sha256=%s,%d\n", name, base64.RawURLEncoding.EncodeToString(hash[:]), len(data)))
	}
	sort.Strings(records)
	files[info+"/RECORD"] = strings.Join(records, "") + info + "/RECORD,,\n"
	for name, data := range files {
		entry, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	wheelHash := sha256.Sum256(wheel.Bytes())
	var metadata, archive, published atomic.Int64
	var jsonIndex atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/legacy/" && r.Method == http.MethodPost {
			if u, pwd, ok := r.BasicAuth(); !ok || u != "__token__" || pwd != token {
				http.Error(w, "upload credential required", http.StatusUnauthorized)
				return
			}
			project, body, err := resource.PyPIUploadBody(r.Header, r.Body, r.ContentLength)
			if err != nil {
				http.Error(w, "invalid multipart", http.StatusBadRequest)
				return
			}
			defer func() { _ = body.Close(); _ = os.Remove(body.Name()) }()
			if project != packageName {
				http.Error(w, "unexpected project", http.StatusBadRequest)
				return
			}
			published.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "credential required", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/simple/" + packageName:
			http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
		case "/simple/" + packageName + "/":
			metadata.Add(1)
			artifactURL := "http://" + r.Host + "/packages/" + wheelName
			if jsonIndex.Load() {
				w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
				_, _ = fmt.Fprintf(w, `{"meta":{"api-version":"1.0"},"name":%q,"files":[{"filename":%q,"url":%q,"hashes":{"sha256":"%x"}}]}`, packageName, wheelName, artifactURL, wheelHash)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, `<!doctype html><html><body><a href="%s#sha256=%x">%s</a></body></html>`, artifactURL, wheelHash, wheelName)
		case "/packages/" + wheelName:
			archive.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(wheel.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-pypi','cli-pypi','registry',?,'{"driver":"pypi","allow_private_network":true}',0,0)`, upstream.URL); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "cli-pypi", `{"token":"`+token+`"}`, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-pypi-policy',?,'cli-pypi',?,'["pypi:fetch"]','proxy',0,0)`, device, packageName); err != nil {
		t.Fatal(err)
	}
	clean := offlineNPMFixtureEnv(env, upstream.URL)
	filtered := clean[:0]
	for _, item := range clean {
		if !strings.HasPrefix(strings.ToUpper(item), "PIP_") {
			filtered = append(filtered, item)
		}
	}
	clean = append(filtered, "PIP_CONFIG_FILE="+os.DevNull, "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	base := append(append([]string{}, args...), "exec", "--provider", "cli-pypi", "--", "pip")
	run := func(pipArgs ...string) ([]byte, error) {
		invocation := append(append([]string{}, base...), pipArgs...)
		cmd := exec.CommandContext(ctx, hufu, invocation...)
		cmd.Dir, cmd.Env = dir, clean
		out, err := cmd.CombinedOutput()
		if bytes.Contains(out, []byte(token)) {
			t.Fatal("pip output exposed upstream credential")
		}
		return out, err
	}
	out, err := run("index", "versions", "--retries", "0", packageName)
	if err != nil || metadata.Load() == 0 || !bytes.Contains(out, []byte("1.0.0")) {
		t.Fatalf("PyPI fixture version lookup failed: exit=%v metadata=%d (private output suppressed)", err, metadata.Load())
	}
	t.Log("PYPI E2E PASS: native pip resolved version 1.0.0 through authenticated Hufu upstream")
	before := metadata.Load()
	target := filepath.Join(dir, "install")
	_, err = run("install", "--no-deps", "--only-binary=:all:", "--retries", "0", "--target", target, packageName+"==1.0.0")
	if err != nil || metadata.Load() <= before || archive.Load() != 1 {
		t.Fatalf("PyPI native install failed: exit=%v metadata=%d archive=%d (private output suppressed)", err, metadata.Load()-before, archive.Load())
	}
	module, err := os.ReadFile(filepath.Join(target, "hufu_pypi_fixture", "__init__.py"))
	if err != nil || !bytes.Equal(module, []byte(files["hufu_pypi_fixture/__init__.py"])) {
		t.Fatal("pip did not install the fixture payload")
	}
	jsonIndex.Store(true)
	secondTarget := filepath.Join(dir, "install-json")
	_, err = run("install", "--no-deps", "--only-binary=:all:", "--retries", "0", "--target", secondTarget, packageName+"==1.0.0")
	if err != nil || archive.Load() != 2 {
		t.Fatalf("PyPI PEP 691 install failed: exit=%v archives=%d", err, archive.Load())
	}
	module, err = os.ReadFile(filepath.Join(secondTarget, "hufu_pypi_fixture", "__init__.py"))
	if err != nil || !bytes.Equal(module, []byte(files["hufu_pypi_fixture/__init__.py"])) {
		t.Fatal("pip did not install the fixture payload from the JSON index")
	}
	t.Log("PYPI E2E PASS: native pip installed authenticated wheels via absolute same-origin links in PEP 503 HTML and PEP 691 JSON")
	if _, err := exec.LookPath("twine"); err != nil {
		t.Log("PyPI native publish verification skipped: Twine unavailable")
		return
	}
	wheelFile := filepath.Join(dir, wheelName)
	if err := os.WriteFile(wheelFile, wheel.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	runTwine := func(allow bool) error {
		invocation := append(append([]string{}, args...), "exec", "--provider", "cli-pypi")
		if allow {
			invocation = append(invocation, "--allow-publish")
		}
		invocation = append(invocation, "--", "twine", "upload", "--disable-progress-bar", wheelFile)
		cmd := exec.CommandContext(ctx, hufu, invocation...)
		cmd.Dir, cmd.Env = dir, clean
		out, err := cmd.CombinedOutput()
		if bytes.Contains(out, []byte(token)) {
			t.Fatal("Twine output exposed upstream credential")
		}
		return err
	}
	if err := runTwine(false); err == nil || published.Load() != 0 {
		t.Fatal("Twine upload bypassed local write opt-in")
	}
	if err := runTwine(true); err == nil || published.Load() != 0 {
		t.Fatal("Twine upload bypassed exact server write grant")
	}
	if _, err := db.Exec(`UPDATE policies SET actions_json='["pypi:fetch","pypi:publish"]' WHERE id='cli-pypi-policy'`); err != nil {
		t.Fatal(err)
	}
	if err := runTwine(true); err != nil || published.Load() != 1 {
		t.Fatalf("Twine fixture upload failed: exit=%v published=%d", err, published.Load())
	}
	t.Log("PYPI E2E PASS: native Twine upload forwarded with both grants and server-owned credentials")

}
