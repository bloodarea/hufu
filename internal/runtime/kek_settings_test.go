// KEK settings tests cover reporting the active KEK source.
package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
)

func TestSettingsReportsActiveKEK(t *testing.T) {
	for _, source := range []string{"local-file", "external-file", "environment", "configured-provider"} {
		t.Run(source, func(t *testing.T) {
			t.Setenv("HUFU_KEK_FILE", "")
			t.Setenv("HUFU_KEK", "")
			if err := os.Unsetenv("HUFU_KEK"); err != nil {
				t.Fatal("could not clear KEK environment for test")
			}
			key := randomKEK(t)
			defer clear(key)
			dataDir := t.TempDir()
			cfg := Config{DataDir: dataDir, KEKVersion: 1, Logger: log.New(io.Discard, "", 0)}
			wantVersion := cfg.KEKVersion
			switch source {
			case "local-file":
				wantVersion = 2
				seedRotatedDatabase(t, filepath.Join(dataDir, "hufu.db"), wantVersion)
				writeOwnerOnlyKey(t, filepath.Join(dataDir, localKEKFileNameFor(wantVersion)), key)
			case "external-file":
				path := filepath.Join(t.TempDir(), "external-kek")
				writeOwnerOnlyKey(t, path, key)
				t.Setenv("HUFU_KEK_FILE", path)
				t.Setenv("HUFU_KEK", base64.StdEncoding.EncodeToString(key))
			case "environment":
				t.Setenv("HUFU_KEK", base64.StdEncoding.EncodeToString(key))
			case "configured-provider":
				wantVersion = 4
				seedRotatedDatabase(t, filepath.Join(dataDir, "hufu.db"), wantVersion)
				cfg.KeyProvider = &recordingKeys{version: wantVersion, key: key}
				t.Setenv("HUFU_KEK_FILE", filepath.Join(t.TempDir(), "unused-kek"))
			}
			r, err := OpenControlPlane(t.Context(), cfg)
			if err != nil {
				t.Fatalf("open control plane: %v", err)
			}
			t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
			// Settings reports the provider chosen at startup even if the environment changes.
			t.Setenv("HUFU_KEK_FILE", filepath.Join(t.TempDir(), "changed-kek"))
			r.adminURL = "https://admin.test"
			r.adminAccepting = true
			h, err := r.adminHandler(r.adminURL)
			if err != nil {
				t.Fatalf("compose admin handler: %v", err)
			}
			sid, _, err := admin.IssueSession(t.Context(), r.adminSessions, "test-admin", time.Now())
			if err != nil {
				t.Fatal("could not issue test session")
			}
			client := &adminWireClient{r: r, h: h, sid: sid}
			const settingsPath = "/api/v1/settings"
			if got := client.request(http.MethodGet, settingsPath, "", false, false); got.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated settings returned status %d", got.Code)
			}
			got := client.request(http.MethodGet, settingsPath, "", true, false)
			if got.Code != http.StatusOK {
				t.Fatalf("authenticated settings returned status %d", got.Code)
			}
			var view struct {
				Security map[string]json.RawMessage `json:"security"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &view); err != nil {
				t.Fatal("settings response is not valid JSON")
			}
			if len(view.Security) != 3 {
				t.Fatal("security must contain exactly three status fields")
			}
			var status admin.SettingsSecurity
			if json.Unmarshal(view.Security["kek_source"], &status.KEKSource) != nil || status.KEKSource != source {
				t.Fatal("settings returned the wrong KEK source")
			}
			if json.Unmarshal(view.Security["kek_version"], &status.KEKVersion) != nil || status.KEKVersion != wantVersion {
				t.Fatalf("settings returned KEK version %d, want %d", status.KEKVersion, wantVersion)
			}
			var available *bool
			if json.Unmarshal(view.Security["kek_rotation_available"], &available) != nil || available == nil || *available {
				t.Fatal("settings should disable rotation outside the native desktop lifecycle")
			}
		})
	}
}
