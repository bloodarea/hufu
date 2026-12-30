// manager_test.go uses an in-memory release feed and temporary fake installations.
// It never accesses GitHub, a real Hufu database, or a real executable.
package update

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/version"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func digest(b []byte) string                                              { a := sha256.Sum256(b); return hex.EncodeToString(a[:]) }
func fixture(v string) (Manifest, map[string][]byte) {
	contents := map[string][]byte{}
	for _, n := range []string{desktopExe, "hufu.exe", helperName, "runtime/hufu-cli-core.dll", "runtime/hufu-desktop-core.dll", "resources/web/index.html", "distribution.json", "config/hufu.env.example"} {
		contents[n] = []byte(n + "-" + v)
	}
	m := Manifest{Product: "Hufu", Version: v, Platform: "windows-amd64", Edition: "windows", Channel: "stable", DataVersion: 5, MinLauncherVersion: version.LauncherVersion, Files: map[string]string{}}
	for n, b := range contents {
		m.Files[n] = digest(b)
		if replaceable(n) {
			m.Replace = append(m.Replace, n)
		}
	}
	return m, contents
}
func put(t *testing.T, root, n string, b []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(n))
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func setup(t *testing.T) (string, Manifest) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "install")
	m, contents := fixture(version.Version)
	for n, b := range contents {
		put(t, root, n, b)
	}
	b, _ := json.Marshal(m)
	put(t, root, manifestName, b)
	put(t, root, "data/hufu.db", []byte("user data"))
	put(t, root, "config/private.toml", []byte("user config"))
	return root, m
}
func pack(t *testing.T, m Manifest, contents map[string][]byte, unsafe string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	prefix := strings.TrimSuffix(packageName(m.Version), ".zip") + "/"
	b, _ := json.Marshal(m)
	f, e := z.Create(prefix + manifestName)
	if e != nil {
		t.Fatal(e)
	}
	f.Write(b)
	for n, b := range contents {
		f, e = z.Create(prefix + n)
		if e != nil {
			t.Fatal(e)
		}
		f.Write(b)
	}
	if unsafe != "" {
		f, e = z.Create(prefix + unsafe)
		if e != nil {
			t.Fatal(e)
		}
		f.Write([]byte("unsafe"))
	}
	if e = z.Close(); e != nil {
		t.Fatal(e)
	}
	return buf.Bytes()
}
func nextVersion() string { return "9.2.0" }
func stage(t *testing.T, root string, blob []byte, target string) (string, Plan) {
	t.Helper()
	dir, e := os.MkdirTemp(root, ".hufu-update-")
	if e != nil {
		t.Fatal(e)
	}
	p := Plan{Current: version.Version, Target: target, SHA256: digest(blob), DataVersion: 5}
	put(t, dir, "package.zip", blob)
	b, _ := json.Marshal(p)
	put(t, dir, "plan.json", b)
	return dir, p
}
func TestUpdateSelectionAndAssetPolicy(t *testing.T) {
	a, ok := pick([]release{{Tag: "v1.10.0"}, {Tag: "v1.9.0"}, {Tag: "v20.0.0-alpha.1", Prerelease: true}, {Tag: "v9.0.0", Draft: true}, {Tag: "v1.2.3.4"}}, version.Version)
	if !ok || a.Tag != "v1.10.0" {
		t.Fatalf("picked %+v", a)
	}
	a, ok = pick([]release{{Tag: "v1.0.0-alpha.10", Prerelease: true}, {Tag: "v1.0.0-beta.1", Prerelease: true}, {Tag: "v1.0.0-rc.2", Prerelease: true}}, "0.9.0-alpha.1")
	if !ok || a.Tag != "v1.0.0-rc.2" {
		t.Fatal(a)
	}
	a.Assets = []asset{{Name: packageName(nextVersion()), URL: "https://unrelated.example/evil.zip"}}
	if _, ok := assetURL(a, packageName(nextVersion())); ok {
		t.Fatal("untrusted URL accepted")
	}
	for _, n := range []string{"../data/hufu.db", "data/hufu.db", "resources/web/assets/../../x", "resources/web/assets/CON", "runtime/private.dll", "resources/web/assets/a:stream", "resources/web/assets/evil.", "config/user.env"} {
		if DistPath(n) {
			t.Fatalf("unsafe path accepted: %s", n)
		}
	}
}
func TestPrepareCheckAndInstallRollback(t *testing.T) {
	root, old := setup(t)
	target := nextVersion()
	next, contents := fixture(target)
	blob := pack(t, next, contents, "")
	name := packageName(target)
	rel := release{Tag: "v" + target, Assets: []asset{{Name: name, URL: releases + "download/v" + target + "/" + name}, {Name: name + ".sha256", URL: releases + "download/v" + target + "/" + name + ".sha256"}}}
	feedBody, _ := json.Marshal([]release{rel})
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var b []byte
		switch r.URL.String() {
		case feed:
			b = feedBody
		case rel.Assets[0].URL:
			b = blob
		case rel.Assets[1].URL:
			b = []byte(digest(blob) + "  " + name + "\n")
		default:
			return nil, errors.New("unexpected request")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Fatal("authentication on update request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Header: make(http.Header)}, nil
	})}
	m := &Manager{root: root, schema: 5, client: client}
	result, e := m.Check(context.Background())
	if e != nil || !result.UpdateAvailable || !result.CanInstall || result.LatestVersion != target {
		t.Fatalf("%+v %v", result, e)
	}
	if e = m.Prepare(context.Background(), target); e != nil {
		t.Fatal(e)
	}
	if e = m.Prepare(context.Background(), "9.1.0"); e == nil {
		t.Fatal("wrong version allowed")
	}
	plan, e := loadPlan(m.readyDir)
	if e != nil {
		t.Fatal(e)
	}
	tx, e := install(root, m.readyDir, plan)
	if e != nil {
		t.Fatal(e)
	}
	got, e := readManifest(filepath.Join(root, manifestName))
	if e != nil || got.Version != target {
		t.Fatal(got.Version, e)
	}
	if e = verifyFiles(root, got, got.Replace); e != nil {
		t.Fatal(e)
	}
	if e = verifyFiles(root, old, []string{desktopExe, "hufu.exe", helperName, "config/hufu.env.example"}); e != nil {
		t.Fatal(e)
	}
	for path, value := range map[string]string{"data/hufu.db": "user data", "config/private.toml": "user config"} {
		b, _ := os.ReadFile(filepath.Join(root, path))
		if string(b) != value {
			t.Fatal("data changed")
		}
	}
	if e = tx.rollback(); e != nil {
		t.Fatal(e)
	}
	restored, e := readManifest(filepath.Join(root, manifestName))
	if e != nil || restored.Version != version.Version {
		t.Fatal(restored.Version, e)
	}
	if e = verifyFiles(root, old, keys(old.Files)); e != nil {
		t.Fatal(e)
	}
}
func TestRejectUnsafeMismatchedAndSchemaChangedPackages(t *testing.T) {
	for _, mode := range []string{"traversal", "bad-file", "schema", "launcher", "tampered-zip", "modified-install"} {
		t.Run(mode, func(t *testing.T) {
			root, old := setup(t)
			m, contents := fixture(nextVersion())
			extra := ""
			switch mode {
			case "traversal":
				extra = "../../evil"
			case "bad-file":
				contents["resources/web/index.html"] = []byte("changed")
			case "schema":
				m.DataVersion++
			case "launcher":
				m.MinLauncherVersion = "99.0.0"
			}
			blob := pack(t, m, contents, extra)
			dir, p := stage(t, root, blob, m.Version)
			if mode == "tampered-zip" {
				p.SHA256 = strings.Repeat("0", 64)
			}
			if mode == "modified-install" {
				put(t, root, "resources/web/index.html", []byte("local edit"))
			}
			if _, e := install(root, dir, p); e == nil {
				t.Fatal("invalid package installed")
			}
			if mode != "modified-install" {
				if e := verifyFiles(root, old, keys(old.Files)); e != nil {
					t.Fatal(e)
				}
			}
			if fileExists(filepath.Join(root, journalName)) {
				t.Fatal("journal left on preflight failure")
			}
		})
	}
}

// A stable candidate must remain visible after a complete page of prereleases.
func TestLatestPagesStableAndLimit(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		calls := 0
		m := New(false, 5)
		m.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			want := feed
			if calls > 1 {
				want += "&page=" + strconv.Itoa(calls)
			}
			if r.URL.String() != want {
				t.Fatalf("unexpected feed URL: %s", r.URL)
			}
			rows := make([]release, feedPageSize)
			for i := range rows {
				rows[i] = release{Tag: "v99.0.0-beta.1", Prerelease: true}
			}
			if calls == 2 && !truncated {
				rows = []release{{Tag: "v9.2.0"}}
			}
			b, _ := json.Marshal(rows)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{"Link": []string{"<https://evil.example/>; rel=next"}}}, nil
		})
		r, err := m.latest(context.Background())
		if truncated {
			if err == nil || err.Error() != "update_feed_page_limit" || calls != feedMaxPages || !m.checked.IsZero() {
				t.Fatalf("truncated feed: calls=%d result=%+v err=%v", calls, r, err)
			}
		} else if err != nil || r.Tag != "v9.2.0" || calls != 2 {
			t.Fatalf("paging: calls=%d result=%+v err=%v", calls, r, err)
		}
	}
}
