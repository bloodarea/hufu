// Real CLI downloads against isolated model fixtures. The optional public
// subcase reads only small, public JSON files with no upstream tokens.
package runtime

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"time"
)

func verifyCLIModelDownloads(t *testing.T, db *sql.DB, deviceID, cli string, args, env []string) {
	t.Helper()
	repo := "fixtures/model"
	for _, driver := range []string{"huggingface", "modelscope"} {
		t.Run("model/"+driver, func(t *testing.T) {
			token := credentialTestValue(t)
			payload := bytes.Repeat([]byte("model-stream-fixture\n"), 1<<17)
			var seen atomic.Int32
			var invalid atomic.Bool
			var method, expectedPrefix string
			method = http.MethodGet
			expectedPrefix = "/" + repo + "/resolve/main/"
			if driver == "modelscope" {
				expectedPrefix = "/models/" + repo + "/resolve/master/"
			}
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				seen.Add(1)
				authOK := req.Header.Get("Authorization") == "Bearer "+token && req.Header.Get("Cookie") == ""
				if driver == "modelscope" {
					cookie, e := req.Cookie("m_session_id")
					authOK = e == nil && cookie.Value == token && req.Header.Get("Authorization") == ""
				}
				if !authOK || req.Method != method || !strings.HasPrefix(req.URL.Path, expectedPrefix) {
					invalid.Store(true)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				if strings.HasSuffix(req.URL.Path, "/truncated.bin") {
					w.Header().Set("Content-Length", "1048576")
					_, _ = io.WriteString(w, "truncated by the isolated upstream")
					return
				}
				_, _ = w.Write(payload)
			}))
			defer up.Close()
			id := "cli-" + driver
			seedCLIModel(t, db, env, deviceID, id, driver, repo, up.URL, token, true)
			cmdArgs := func(repo, file, out string) []string {
				return append(append([]string{}, args...), "model", "download", "--provider", id, "--driver", driver, "--repo", repo, "--file", file, "--out", out)
			}
			run := func(argv []string) ([]byte, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				command := exec.CommandContext(ctx, cli, argv...)
				command.Env = env
				return command.CombinedOutput()
			}
			at := t.TempDir()
			for _, failure := range []struct{ repo, file string }{{"fixtures/other", "weights.bin"}, {repo, "truncated.bin"}} {
				out := filepath.Join(at, "must-not-exist.bin")
				output, err := run(cmdArgs(failure.repo, failure.file, out))
				if err == nil || bytes.Contains(output, []byte(token)) {
					t.Fatal("denied or interrupted download appeared successful or leaked fixture token")
				}
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatal("failed download left a file")
				}
			}
			// Only the allowed repo's interrupted transfer should have reached the upstream so far.
			if seen.Load() != 1 || invalid.Load() {
				t.Fatal("unexpected request exceeded the model repository grant")
			}
			expectedDigest := fmt.Sprintf("%x", sha256.Sum256(payload))
			bad := filepath.Join(at, "bad-hash.bin")
			badArgs := append(cmdArgs(repo, "nested/weights.bin", bad), "--size", fmt.Sprint(len(payload)), "--sha256", strings.Repeat("0", 64))
			rejected, rejectedErr := run(badArgs)
			if rejectedErr == nil || bytes.Contains(rejected, []byte(token)) || !strings.Contains(string(rejected), "SHA-256") {
				t.Fatal("incorrect digest not safely rejected")
			}
			if _, err := os.Stat(bad); !os.IsNotExist(err) {
				t.Fatal("unverified output was retained")
			}
			out := filepath.Join(at, "model.bin")
			verifiedArgs := append(cmdArgs(repo, "nested/weights.bin", out), "--size", fmt.Sprint(len(payload)), "--sha256", expectedDigest)
			output, err := run(verifiedArgs)
			if err != nil || bytes.Contains(output, []byte(token)) {
				t.Fatal("scoped model download failed")
			}
			got, err := os.ReadFile(out)
			if err != nil || sha256.Sum256(got) != sha256.Sum256(payload) || seen.Load() != 3 || invalid.Load() {
				t.Fatal("model bytes or upstream requests differ")
			}
			t.Logf("%s production CLI: authorized nested model file streamed (%d bytes); other repo denied; truncated file cleaned", driver, len(payload))
		})
	}
	if os.Getenv("HUFU_RUN_MODEL_PUBLIC_E2E") != "1" {
		return
	}
	for _, item := range []struct{ driver, repo string }{
		{"huggingface", "google-bert/bert-base-uncased"}, {"modelscope", "google-bert/bert-base-chinese"},
	} {
		t.Run("model-public/"+item.driver, func(t *testing.T) {
			id := "public-" + item.driver
			seedCLIModel(t, db, env, deviceID, id, item.driver, item.repo, modelOrigin(item.driver), anonymousModelCredential, false)
			out := filepath.Join(t.TempDir(), "config.json")
			args := append(append([]string{}, args...), "model", "download", "--provider", id, "--driver", item.driver, "--repo", item.repo, "--file", "config.json", "--out", out)
			ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, cli, args...)
			cmd.Env = env
			msg, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("public config did not pass through Hufu: %.100s", msg)
			}
			body, err := os.ReadFile(out)
			var config struct {
				ModelType string `json:"model_type"`
			}
			if err != nil || json.Unmarshal(body, &config) != nil || config.ModelType != "bert" {
				t.Fatal("public BERT config bytes invalid")
			}
			t.Logf("%s actual public BERT config downloaded through hufu and hufud (%d bytes)", item.driver, len(body))
		})
	}
}
func seedCLIModel(t *testing.T, db *sql.DB, env []string, device, id, driver, repo, base, credential string, allowPrivate bool) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"driver": driver, "allow_private_network": allowPrivate, "model_anonymous": credential == anonymousModelCredential})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES(?,?,'registry',?,?,0,0)`, id, id, base, string(raw)); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, id, credential, env)
	if _, err = db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES(?,?,?,?, '["model:download"]','proxy',0,0)`, fmt.Sprintf("%s-policy", id), device, id, repo); err != nil {
		t.Fatal(err)
	}
}
