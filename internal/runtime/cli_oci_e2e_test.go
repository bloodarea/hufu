// CLI OCI e2e helpers verify managed OCI registry workflows.
package runtime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixtureDigest(buf []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(buf)) }

func verifyCLIOCI(t *testing.T, db *sql.DB, device, client string, args, env []string) {
	if os.Getenv("HUFU_RUN_OCI_E2E") != "1" {
		return
	}
	tool, err := exec.LookPath("regctl")
	if err != nil {
		t.Fatal(err)
	}
	const repo = "team/fixture"
	const syntheticPAT = "fixture-oci-pat"
	const pull = "repository:" + repo + ":pull"
	const push = "repository:" + repo + ":pull,push"
	const path = "/v2/" + repo
	var mu sync.Mutex
	blobs := map[string][]byte{}
	uploads := map[string][]byte{}
	manifests := map[string][]byte{}
	media := map[string]string{}
	var next, pullHits, pushHits, blobWrites, blobReads, anonymousExchanges int
	var anonymous bool
	var issuer string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/token" {
			u, p, ok := r.BasicAuth()
			scope := r.URL.Query().Get("scope")
			if anonymous {
				if r.Header.Get("Authorization") != "" || scope != pull {
					w.WriteHeader(403)
					return
				}
				anonymousExchanges++
			} else if !ok || u != "fixture-user" || p != syntheticPAT || (scope != pull && scope != push) {
				w.WriteHeader(403)
				return
			}
			tok := "pull-fixture"
			if scope == push {
				tok = "push-fixture"
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"token":%q,"expires_in":900}`, tok)
			return
		}
		read := r.Method == "HEAD" || r.Method == "GET"
		if (read && r.Header.Get("Authorization") != "Bearer pull-fixture") || (!read && r.Header.Get("Authorization") != "Bearer push-fixture") {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+issuer+`/token",service="fixture"`)
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		p := r.URL.Path
		readBytes := func() []byte { b, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20)); return b }
		switch {
		case r.Method == "POST" && p == path+"/blobs/uploads/":
			next++
			loc := fmt.Sprintf("%s/blobs/uploads/%d", path, next)
			uploads[loc] = nil
			w.Header().Set("Location", issuer+loc)
			w.Header().Set("Range", "0-0")
			w.WriteHeader(202)
		case (r.Method == "PATCH" || r.Method == "PUT") && strings.HasPrefix(p, path+"/blobs/uploads/"):
			b, ok := uploads[p]
			if !ok {
				w.WriteHeader(404)
				return
			}
			b = append(b, readBytes()...)
			if r.Method == "PATCH" {
				uploads[p] = b
				w.Header().Set("Location", p)
				w.Header().Set("Range", fmt.Sprintf("0-%d", len(b)-1))
				w.WriteHeader(202)
				return
			}
			d := r.URL.Query().Get("digest")
			if d != fixtureDigest(b) {
				w.WriteHeader(400)
				return
			}
			delete(uploads, p)
			blobs[d] = b
			blobWrites++
			w.Header().Set("Docker-Content-Digest", d)
			w.Header().Set("Location", path+"/blobs/"+d)
			w.WriteHeader(201)
		case read && strings.HasPrefix(p, path+"/blobs/"):
			b, ok := blobs[strings.TrimPrefix(p, path+"/blobs/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(b)))
			w.Header().Set("Docker-Content-Digest", fixtureDigest(b))
			if r.Method == "GET" {
				blobReads++
				_, _ = w.Write(b)
			}
		case r.Method == "PUT" && strings.HasPrefix(p, path+"/manifests/"):
			b := readBytes()
			var m struct {
				Config struct{ Digest string }
				Layers []struct{ Digest string }
			}
			if json.Unmarshal(b, &m) != nil || blobs[m.Config.Digest] == nil || len(m.Layers) != 1 || blobs[m.Layers[0].Digest] == nil {
				w.WriteHeader(400)
				return
			}
			d := fixtureDigest(b)
			manifests[p] = b
			manifests[path+"/manifests/"+d] = b
			media[p] = r.Header.Get("Content-Type")
			media[path+"/manifests/"+d] = media[p]
			pushHits++
			w.Header().Set("Docker-Content-Digest", d)
			w.Header().Set("Location", path+"/manifests/"+d)
			w.WriteHeader(201)
		case read && strings.HasPrefix(p, path+"/manifests/"):
			b, ok := manifests[p]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Type", media[p])
			w.Header().Set("Content-Length", fmt.Sprint(len(b)))
			w.Header().Set("Docker-Content-Digest", fixtureDigest(b))
			if r.Method == "GET" {
				pullHits++
				_, _ = w.Write(b)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()
	mu.Lock()
	issuer = up.URL
	mu.Unlock()
	if _, err = db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('cli-oci','cli-oci','registry',?,'{"driver":"oci","allow_private_network":true}',0,0)`, up.URL); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "cli-oci", `{"token":"`+syntheticPAT+`","username":"fixture-user"}`, env)
	if _, err = db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('cli-oci-policy',?,'cli-oci',?,'["oci:pull","oci:push"]','proxy',0,0)`, device, repo); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in, out := filepath.Join(dir, "image.tar"), filepath.Join(dir, "fetched.tar")
	layer := new(bytes.Buffer)
	archive(t, layer, map[string][]byte{"marker.txt": []byte("OCI E2E marker\n")})
	cfg := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[%q]}}`, fixtureDigest(layer.Bytes())))
	f, err := os.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	archive(t, f, map[string][]byte{"manifest.json": []byte(`[{"Config":"config.json","RepoTags":["fixture:latest"],"Layers":["layer.tar"]}]`), "config.json": cfg, "layer.tar": layer.Bytes()})
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	run := func(mode, file string, write bool) ([]byte, error) {
		opts := append(append([]string{}, args...), "serve", "--provider", "cli-oci", "--driver", "oci", "--json")
		if write {
			opts = append(opts, "--allow-publish")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		srv := exec.CommandContext(ctx, client, opts...)
		srv.Env = env
		stdout, err := srv.StdoutPipe()
		if err != nil {
			return nil, err
		}
		var srvErr bytes.Buffer
		srv.Stderr = &srvErr
		if err = srv.Start(); err != nil {
			return nil, err
		}
		defer func() { _ = srv.Process.Signal(os.Interrupt); _ = srv.Wait() }()
		var report struct {
			Registry     string `json:"registry"`
			DockerConfig string `json:"docker_config"`
		}
		if err = json.NewDecoder(stdout).Decode(&report); err != nil {
			return nil, fmt.Errorf("serve report: %w", err)
		}
		host := strings.TrimPrefix(report.Registry, "http://")
		cmd := exec.CommandContext(ctx, tool, "--host", "reg="+host+",tls=disabled", "image", mode, host+"/team/fixture:latest", file)
		cmd.Env = append(append([]string{}, env...), "DOCKER_CONFIG="+report.DockerConfig, "REGCTL_CONFIG="+filepath.Join(dir, "regctl.json"))
		cmd.Dir = dir
		b, err := cmd.CombinedOutput()
		if bytes.Contains(b, []byte(syntheticPAT)) {
			t.Fatal("upstream credential appeared in client output")
		}
		return b, err
	}
	if msg, err := run("import", in, false); err == nil {
		t.Fatalf("OCI import without CLI write opt-in succeeded: %s", msg)
	}
	if _, err = db.Exec(`UPDATE policies SET actions_json='["oci:pull"]' WHERE id='cli-oci-policy'`); err != nil {
		t.Fatal(err)
	}
	if msg, err := run("import", in, true); err == nil {
		t.Fatalf("OCI import without server write grant succeeded: %s", msg)
	}
	mu.Lock()
	unauthorizedWrites := next + blobWrites + pushHits
	mu.Unlock()
	if unauthorizedWrites != 0 {
		t.Fatalf("denied OCI write reached upstream: %d", unauthorizedWrites)
	}
	if _, err = db.Exec(`UPDATE policies SET actions_json='["oci:pull","oci:push"]' WHERE id='cli-oci-policy'`); err != nil {
		t.Fatal(err)
	}
	t.Log("OCI writes denied independently by missing CLI opt-in and missing server grant; no upstream write")
	if msg, err := run("import", in, true); err != nil {
		t.Fatalf("OCI import: %v: %s", err, msg)
	}
	if msg, err := run("export", out, false); err != nil {
		t.Fatalf("OCI export: %v: %s", err, msg)
	}
	fetched, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer fetched.Close()
	tr := tar.NewReader(fetched)
	found := false
	for {
		_, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(tr, 2<<20))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.HasPrefix(payload, []byte{0x1f, 0x8b}) {
			zip, e := gzip.NewReader(bytes.NewReader(payload))
			if e != nil {
				t.Fatal(e)
			}
			payload, e = io.ReadAll(io.LimitReader(zip, 2<<20))
			_ = zip.Close()
			if e != nil {
				t.Fatal(e)
			}
		}
		if fixtureDigest(payload) == fixtureDigest(layer.Bytes()) {
			found = true
		}
	}
	if !found {
		t.Fatal("exported image does not contain the expected layer digest")
	}
	mu.Lock()
	anonymous = true
	mu.Unlock()
	if _, err := db.Exec(`UPDATE providers SET config_json=json_set(config_json,'$.oci_anonymous',json('true')) WHERE id='cli-oci'`); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, "cli-oci", anonymousOCICredential, env)
	if msg, err := run("export", filepath.Join(dir, "public.tar"), false); err != nil {
		t.Fatalf("anonymous OCI export: %v: %s", err, msg)
	}
	if msg, err := run("import", in, true); err == nil {
		t.Fatalf("public OCI provider allowed a write with policy and opt-in: %s", msg)
	}

	mu.Lock()
	defer mu.Unlock()
	if pushHits != 1 || blobWrites < 2 || blobReads < 2 || pullHits == 0 || anonymousExchanges != 1 {
		t.Fatalf("push=%d pull=%d blob writes=%d reads=%d", pushHits, pullHits, blobWrites, blobReads)
	}
	t.Log("OCI native anonymous pull succeeded without PAT; anonymous push denied")
	t.Logf("OCI authenticated manifest push/pull and content verified: push=%d pull=%d blob writes=%d reads=%d digest=%s", pushHits, pullHits, blobWrites, blobReads, fixtureDigest(manifests[path+"/manifests/latest"]))
}

func archive(t *testing.T, w io.Writer, files map[string][]byte) {
	t.Helper()
	tw := tar.NewWriter(w)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0600}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}
