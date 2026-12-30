// Uses only a local upstream and synthetic credential. Both client intent and
// server policy must allow a native npm package publication.
package runtime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func verifyCLINPMPublish(t *testing.T, db *sql.DB, deviceID, clientExe string, clientArgs, env []string) {
	t.Helper()
	const packageName = "@cliwrites/pkg"
	const upstreamToken = "synthetic-cli-npm-publish"
	const registryPrefix = "/api/packages/fixture/npm"
	var versioned atomic.Bool
	archivePath := func() string {
		if versioned.Load() {
			return "/" + packageName + "/-/1.0.1/pkg-1.0.1.tgz"
		}
		return "/" + packageName + "/-/pkg-1.0.1.tgz"
	}
	var reached, accepted atomic.Int64
	var rejectedArchive, authenticatedArchive, authenticatedMetadata atomic.Int64
	archive := npmTestArchive(t, packageName)
	sum := sha512.Sum512(archive)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	var installing atomic.Bool
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hufu-Npm-Origin") != "" {
			http.Error(w, "internal routing header reached upstream", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPut {
			reached.Add(1)
		}
		route, ok := strings.CutPrefix(r.URL.Path, registryPrefix)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if installing.Load() && r.Method == http.MethodGet {
			switch {
			case strings.HasSuffix(route, ".tgz"):
				if route != archivePath() || r.Header.Get("Authorization") != "Bearer "+upstreamToken {
					rejectedArchive.Add(1)
					http.Error(w, "fixture archive requires authenticated bridge access", http.StatusUnauthorized)
					return
				}
				authenticatedArchive.Add(1)
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(archive)
				return
			case route == "/"+packageName && r.Header.Get("Authorization") == "Bearer "+upstreamToken:
				authenticatedMetadata.Add(1)
				origin, err := url.Parse("http://" + r.Host)
				if err != nil {
					http.Error(w, "fixture error", http.StatusInternalServerError)
					return
				}
				origin.Path = registryPrefix + archivePath()
				origin.RawPath = strings.Replace(origin.Path, packageName, "%40cliwrites%2Fpkg", 1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name": packageName, "dist-tags": map[string]string{"latest": "1.0.1"},
					"versions": map[string]any{"1.0.1": map[string]any{
						"name": packageName, "version": "1.0.1", "dist": map[string]string{"tarball": origin.String(), "integrity": integrity},
					}},
				})
				return
			}
		}
		if r.Method != http.MethodPut || route != "/"+packageName || r.Header.Get("Authorization") != "Bearer "+upstreamToken {
			http.Error(w, "unexpected fixture request", http.StatusUnauthorized)
			return
		}
		var pkg struct {
			Name        string
			Versions    map[string]json.RawMessage
			Attachments map[string]struct{ Data string } `json:"_attachments"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&pkg); err != nil || pkg.Name != packageName || len(pkg.Versions["1.0.1"]) == 0 || len(pkg.Attachments) != 1 {
			http.Error(w, "invalid fixture publish", http.StatusBadRequest)
			return
		}
		for _, file := range pkg.Attachments {
			if file.Data == "" {
				http.Error(w, "missing archive", http.StatusBadRequest)
				return
			}
		}
		accepted.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer registry.Close()
	registryBase := registry.URL + registryPrefix
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-npm-write','cli-npm-write','registry',?,'{"allow_private_network":true}',0,0)`, registryBase); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "cli-npm-write", `{"token":"`+upstreamToken+`"}`, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-npm-write-policy',?,'cli-npm-write',?,'["npm:install"]','proxy',0,0)`, deviceID, packageName); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"`+packageName+`","version":"1.0.1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	clean := offlineNPMFixtureEnv(env, registryBase)
	publish := func(caseName string, optIn, shouldSucceed bool) {
		t.Helper()
		before := reached.Load()
		args := append(append([]string{}, clientArgs...), "exec", "--provider", "cli-npm-write", "--scope", "@cliwrites")
		if optIn {
			args = append(args, "--allow-publish")
		}
		args = append(args, "--", "npm", "publish", dir, "--ignore-scripts", "--fetch-retries=0", "--fetch-timeout=10000", "--cache", filepath.Join(t.TempDir(), "cache"), "--registry", registryBase)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, clientExe, args...)
		cmd.Dir, cmd.Env = dir, clean
		out, err := cmd.CombinedOutput()
		if bytes.Contains(out, []byte(upstreamToken)) {
			t.Fatal("npm exposed the upstream credential")
		}
		delta := reached.Load() - before
		if shouldSucceed {
			if err != nil || delta != 1 || accepted.Load() != 1 {
				t.Fatalf("%s: success not verified (exit=%v requests=%d accepted=%d)", caseName, err, delta, accepted.Load())
			}
		} else if err == nil || !bytes.Contains(out, []byte("403")) || delta != 0 {
			t.Fatalf("%s: expected a 403 and zero upstream PUTs (exit=%v, 403=%t, requests=%d)", caseName, err, bytes.Contains(out, []byte("403")), delta)
		}
		t.Logf("PROXY EVIDENCE: npm publish %s (upstream=%d)", caseName, delta)
	}
	publish("denied by server read-only policy", true, false)
	if _, err := db.Exec(`UPDATE policies SET actions_json='["npm:install","npm:publish"]' WHERE id='cli-npm-write-policy'`); err != nil {
		t.Fatal(err)
	}
	publish("denied without CLI write intent", false, false)
	publish("allowed with explicit CLI intent and server grant", true, true)

	// Exercise native npm, not just packument retrieval: the archive requires
	// the same server-only credential and npm must verify integrity.
	if _, err := db.Exec(`UPDATE policies SET actions_json='["npm:install"]' WHERE id='cli-npm-write-policy'`); err != nil {
		t.Fatal(err)
	}
	for _, releaseInPath := range []bool{false, true} {
		versioned.Store(releaseInPath)
		installDir := t.TempDir()
		installing.Store(true)
		runInstall := func(npmArgs ...string) {
			t.Helper()
			installCtx, cancelInstall := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancelInstall()
			args := append(append([]string{}, clientArgs...), "exec", "--provider", "cli-npm-write", "--scope", "@cliwrites", "--", "npm")
			args = append(args, npmArgs...)
			args = append(args, "--no-audit", "--no-fund", "--ignore-scripts", "--fetch-retries=0", "--fetch-timeout=10000", "--cache", filepath.Join(t.TempDir(), "cache"), "--registry", registryBase)
			cmd := exec.CommandContext(installCtx, clientExe, args...)
			cmd.Dir, cmd.Env = installDir, clean
			beforeMetadata, beforeArchive := authenticatedMetadata.Load(), authenticatedArchive.Load()
			out, err := cmd.CombinedOutput()
			if bytes.Contains(out, []byte(upstreamToken)) {
				t.Fatal("npm exposed upstream credential during install")
			}
			if err != nil || authenticatedMetadata.Load() <= beforeMetadata || authenticatedArchive.Load() != beforeArchive+1 || rejectedArchive.Load() != 0 {
				t.Fatalf("private npm %s unsuccessful (exit=%v, metadata=%d, authenticated archive=%d, rejected archive=%d)", npmArgs[0], err, authenticatedMetadata.Load(), authenticatedArchive.Load(), rejectedArchive.Load())
			}
			got, err := os.ReadFile(filepath.Join(installDir, "node_modules", "@cliwrites", "pkg", "payload.txt"))
			if err != nil || string(got) != "installed through Hufu" {
				t.Fatalf("archive was not installed: %v", err)
			}
		}
		runInstall("install", packageName)
		lock, err := os.ReadFile(filepath.Join(installDir, "package-lock.json"))
		var data struct {
			Packages map[string]struct {
				Version, Integrity, Resolved string
			}
		}
		if err != nil || json.Unmarshal(lock, &data) != nil || bytes.Contains(lock, []byte("127.0.0.1")) {
			t.Fatal("npm lockfile did not omit the ephemeral registry URL")
		}
		entry := data.Packages["node_modules/"+packageName]
		if entry.Version != "1.0.1" || entry.Integrity != integrity || entry.Resolved != "" {
			t.Fatal("npm lockfile did not preserve version and integrity without a resolved URL")
		}
		// Each hufu exec owns a new bridge; the second npm starts with a fresh cache.
		runInstall("ci")
		t.Logf("PROXY EVIDENCE: native npm install and fresh-bridge npm ci succeeded; versioned archive path=%v", releaseInPath)
	}
}

func npmTestArchive(t *testing.T, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	g := gzip.NewWriter(&buf)
	w := tar.NewWriter(g)
	files := map[string]string{
		"package/package.json": `{"name":"` + name + `","version":"1.0.1"}`,
		"package/payload.txt":  "installed through Hufu",
	}
	for filename, data := range files {
		if err := w.WriteHeader(&tar.Header{Name: filename, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// offlineNPMFixtureEnv removes host npm configuration, disables background
// network features, and routes non-loopback npm HTTP to an unavailable local
// proxy. The registry argument must be the test's loopback fixture.
func offlineNPMFixtureEnv(env []string, registry string) []string {
	clean := make([]string, 0, len(env)+12)
	for _, setting := range env {
		key, _, _ := strings.Cut(setting, "=")
		key = strings.ToUpper(key)
		if !strings.HasPrefix(key, "NPM_CONFIG_") && !strings.HasSuffix(key, "_PROXY") && key != "NO_PROXY" {
			clean = append(clean, setting)
		}
	}
	return append(clean,
		"NPM_CONFIG_GLOBALCONFIG="+os.DevNull, "NPM_CONFIG_UPDATE_NOTIFIER=false",
		"NPM_CONFIG_AUDIT=false", "NPM_CONFIG_FUND=false",
		"NPM_CONFIG_REGISTRY="+registry,
		"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1",
		"NO_PROXY=localhost,127.0.0.1,::1")
}
