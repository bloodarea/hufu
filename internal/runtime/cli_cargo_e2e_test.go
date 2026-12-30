// CLI Cargo e2e helper verifies managed Cargo workflows.
package runtime

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/bloodarea/hufu/internal/resource"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var cargoSensitiveURL = regexp.MustCompile(`http://127\.0\.0\.1:[0-9]+/c/[a-zA-Z0-9_-]+`)

func verifyCLICargo(t *testing.T, db *sql.DB, device, client string, args, env []string) {
	t.Helper()
	var index, archive, other, published atomic.Int64
	var versionIndex atomic.Value
	const token = "synthetic-cargo-read"
	var crate bytes.Buffer
	gz := gzip.NewWriter(&crate)
	tw := tar.NewWriter(gz)
	for name, data := range map[string]string{"Cargo.toml": "[package]\nname = \"serde\"\nversion = \"1.0.0\"\nedition = \"2021\"\n", "src/lib.rs": "pub fn fixture() {}\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: "serde-1.0.0/" + name, Mode: 0644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(crate.Bytes())

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != token {
			http.Error(w, "unauthorized", 401)
			return
		}
		switch r.URL.Path {
		case "/hu/fu/hufu-cargo-fixture":
			if entry := versionIndex.Load(); entry != nil {
				io.WriteString(w, entry.(string))
				return
			}
			http.NotFound(w, r)
		case "/api/v1/crates/new":
			name, upload, err := resource.ParseCargoPublish(r.Body, r.ContentLength)
			if upload != nil {
				defer os.Remove(upload.Name())
				defer upload.Close()
			}
			if r.Method != "PUT" || name != "hufu-cargo-fixture" || err != nil {
				http.Error(w, "invalid upload", 400)
				return
			}
			published.Add(1)
			versionIndex.Store(fmt.Sprintf(`{"name":"hufu-cargo-fixture","vers":"1.0.0","deps":[],"cksum":"%x","features":{},"yanked":false}`+"\n", sum))
			io.WriteString(w, `{"warnings":{}}`)

		case "/se/rd/serde":
			index.Add(1)
			fmt.Fprintf(w, `{"name":"serde","vers":"1.0.0","deps":[],"cksum":"%x","features":{},"yanked":false}`+"\n", sum)
		case "/crates/serde/serde-1.0.0.crate":
			archive.Add(1)
			w.Write(crate.Bytes())
		default:
			other.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-cargo','cli-cargo','registry',?,'{"driver":"cargo","allow_private_network":true}',0,0)`, upstream.URL); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "cli-cargo", token, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-cargo-policy',?,'cli-cargo','serde','["cargo:fetch"]','proxy',0,0)`, device); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, client, append(append([]string{}, args...), "serve", "--provider", "cli-cargo", "--driver", "cargo", "--json")...)
	tmp := t.TempDir()
	cmd.Env = append(append([]string{}, env...), "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	line, err := bufio.NewReader(pipe).ReadBytes('\n')
	if err != nil {
		t.Fatal("missing serve report")
	}
	var info struct {
		Config string `json:"cargo_config"`
	}
	if err = json.Unmarshal(line, &info); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(info.Config)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(conf), "registry = \"sparse+")
	base, _, end := strings.Cut(rest, "\"")
	if !ok || !end || !strings.HasPrefix(base, "http://127.0.0.1:") {
		t.Fatal("invalid sparse config")
	}
	hc := http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(u string) (int, string) {
		resp, err := hc.Get(u)
		if err != nil {
			t.Fatal("fixture request failed")
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal("fixture response failed")
		}
		return resp.StatusCode, string(b)
	}
	code, cfg := get(base + "config.json")
	var config struct{ DL string }
	if code != 200 || json.Unmarshal([]byte(cfg), &config) != nil || !strings.HasPrefix(config.DL, base) {
		t.Fatal("invalid local download template")
	}
	if code, _ := get(base + "se/rd/serde"); code != 200 {
		t.Fatalf("index status %d", code)
	}
	url := strings.NewReplacer("{crate}", "serde", "{version}", "1.0.0").Replace(config.DL)
	if code, body := get(url); code != 200 || body != crate.String() {
		t.Fatalf("archive status %d", code)
	}
	if code, _ := get(strings.ReplaceAll(url, "serde", "other")); code < 400 || index.Load() != 1 || archive.Load() != 1 || other.Load() != 0 {
		t.Fatal("scope check failed")
	}
	if os.Getenv("HUFU_CARGO_NATIVE_E2E") == "1" {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{"Cargo.toml": "[package]\nname=\"fixture\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nserde=\"=1.0.0\"\n", "src/lib.rs": ""} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		run := exec.CommandContext(ctx, "cargo", "fetch")
		run.Dir = dir
		for _, e := range env {
			if !strings.HasPrefix(strings.ToUpper(e), "CARGO_") {
				run.Env = append(run.Env, e)
			}
		}
		run.Env = append(run.Env, "CARGO_HOME="+filepath.Dir(info.Config))
		out, err := run.CombinedOutput()
		if err != nil || index.Load() < 2 || archive.Load() < 2 {
			t.Fatalf("native cargo fetch failed: %v index=%d archive=%d (%s)", err, index.Load(), archive.Load(), strings.ReplaceAll(string(out), base, "[loopback]/"))
		}
		t.Log("CARGO NATIVE E2E PASS: cargo fetch validated index checksum and downloaded the crate through the production tunnel")
		pubDir := t.TempDir()
		if err := os.Mkdir(filepath.Join(pubDir, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{"Cargo.toml": "[package]\nname=\"hufu-cargo-fixture\"\nversion=\"1.0.0\"\nedition=\"2021\"\ndescription=\"Synthetic Hufu fixture\"\nlicense=\"MIT\"\n", "src/lib.rs": "pub fn fixture() {}\n"} {
			if err := os.WriteFile(filepath.Join(pubDir, name), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		publish := func(allow bool) ([]byte, error) {
			a := append(append([]string{}, args...), "exec", "--provider", "cli-cargo")
			if allow {
				a = append(a, "--allow-publish")
			}
			a = append(a, "--", "cargo", "publish", "--allow-dirty", "--no-verify")
			cmd := exec.CommandContext(ctx, client, a...)
			cmd.Env, cmd.Dir = env, pubDir
			return cmd.CombinedOutput()
		}
		if out, err := publish(false); err == nil || !bytes.Contains(out, []byte("requires --allow-publish")) || published.Load() != 0 {
			t.Fatal("Cargo publish local write gate failed")
		}
		if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-cargo-publish-fetch',?,'cli-cargo','hufu-cargo-fixture','["cargo:fetch"]','proxy',0,0)`, device); err != nil {
			t.Fatal(err)
		}
		if _, err := publish(true); err == nil || published.Load() != 0 {
			t.Fatal("Cargo publish server grant gate failed")
		}
		if _, err := db.Exec(`UPDATE policies SET actions_json='["cargo:fetch","cargo:publish"]' WHERE id='cli-cargo-publish-fetch'`); err != nil {
			t.Fatal(err)
		}
		if out, err := publish(true); err != nil || published.Load() != 1 {
			t.Fatalf("native Cargo publish failed: %v hits=%d output=%s", err, published.Load(), cargoSensitiveURL.ReplaceAllString(string(out), "[loopback]"))
		}
		t.Log("CARGO NATIVE PUBLISH E2E PASS: without intent and without grant denied; approved crate reached local mock")

	}
	t.Log("CARGO E2E PASS: sparse config, authenticated index and archive through production tunnel; unauthorized crate denied")
}
