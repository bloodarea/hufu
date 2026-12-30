// Provider configuration must be creatable and repairable through the real
// admin HTTP layer; the short-token path then reads exactly what was written.
package runtime

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/authz"
)

func TestAdminWireGitHubAppConfigRoundTrip(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	body := wireJSON(t, map[string]any{
		"name":     "managed-app",
		"kind":     "githubapp",
		"base_url": "https://ghe.example.test/",
		"config": map[string]any{
			"app_id":          "12345",
			"installation_id": 77,
			"repositories":    map[string]int64{"owner/repo": 4242},
		},
		"credential": wireSyntheticCredential(t),
	})
	response := c.call(t, "POST", "/api/v1/providers", body, 201)
	id := wireID(t, response)

	providers := c.call(t, "GET", "/api/v1/providers", "", 200)
	var view []adminProviderView
	if err := json.Unmarshal(providers.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view) != 1 {
		t.Fatalf("providers=%d", len(view))
	}
	got := view[0]
	if got.Config.AppID != "12345" || got.Config.InstallationID != 77 || got.Config.Repositories["owner/repo"] != 4242 {
		t.Fatalf("config projection = %+v", got.Config)
	}
	if strings.Contains(providers.Body.String(), "credential") {
		// credential_configured is an allowed boolean; a plaintext field is not.
		if strings.Contains(providers.Body.String(), wireSyntheticCredential(t)) {
			t.Fatal("credential plaintext leaked through the provider projection")
		}
	}

	row, err := c.r.providerCredentialRow(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if row.config.AppID != "12345" || row.config.InstallationID != 77 || row.config.Repositories["owner/repo"] != 4242 {
		t.Fatalf("runtime config did not persist: %+v", row.config)
	}
	t.Log("githubapp config created over HTTP is what the short-token path reads")
}

func TestAdminWireProviderConfigUpdateBindsRepositoryIDs(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	id, _ := c.providerOfKind(t, "githubapp", map[string]any{
		"app_id": "555", "installation_id": 9, "repositories": map[string]int64{"owner/repo": 111},
	})
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]any{
		"app_id": "555", "installation_id": 9, "repositories": map[string]int64{"owner/repo": 111, "owner/other": 222},
	}}), 204)
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]any{
		"app_id": "555", "installation_id": 9, "repositories": map[string]int64{"owner/repo": 999},
	}}), 409)
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]any{
		"app_id": "555", "installation_id": 9, "repositories": map[string]int64{"owner/other": 222},
	}}), 409)
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]any{
		"app_id": "1", "installation_id": 0, "repositories": map[string]int64{},
	}}), 400)
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]any{"unknown": "x"}}), 400)

	var raw string
	if err := c.r.db.QueryRow(`SELECT config_json FROM providers WHERE id=?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored providerRuntimeConfig
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Repositories["owner/repo"] != 111 || stored.Repositories["owner/other"] != 222 {
		t.Fatalf("refused updates changed stored bindings: %+v", stored.Repositories)
	}
	var events int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='provider.config_updated'`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("audited config updates = %d, want only the accepted one", events)
	}
}

func TestAdminWireOneGitHubInstallationMultipleIndependentRepositoryGrants(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	id, credential := c.providerOfKind(t, "githubapp", map[string]any{
		"app_id": "555", "installation_id": 9,
	})
	c.device(t, "device-one")
	c.device(t, "device-two")
	grant := func(device, repository string, want int) {
		t.Helper()
		c.call(t, "POST", "/api/v1/policies", wireJSON(t, map[string]any{
			"device_id": device, "provider_id": id, "resource_pattern": repository,
			"actions": []string{"git:pull"}, "route_mode": "short_token", "max_ttl_sec": 60, "enabled": true,
		}), want)
	}
	grant("device-one", "owner/first", 409)
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]any{
		"app_id": "555", "installation_id": 9, "repositories": map[string]int64{"owner/first": 111, "owner/second": 222},
	}}), 204)
	var count int
	if err := c.r.db.QueryRow("SELECT count(*) FROM policies WHERE provider_id=?", id).Scan(&count); err != nil || count != 0 {
		t.Fatal("registering repositories must not grant any device access")
	}
	grant("device-one", "owner/first", 201)
	grant("device-one", "owner/second", 201)
	grant("device-two", "owner/second", 201)
	grant("device-two", "owner/missing", 409)
	grant("device-two", "owner/*", 400)
	check := func(device, repo, service string, allowed bool) {
		t.Helper()
		decision, err := c.r.Authorize(t.Context(), authz.Request{
			DeviceID: device, ProviderID: id, Method: "GET",
			RawPath: "/" + repo + ".git/info/refs", RawQuery: "service=" + service,
		})
		if err != nil || decision.Allowed != allowed {
			t.Fatalf("authorization for %s %s %s = %t, %v; want %t", device, repo, service, decision.Allowed, err, allowed)
		}
	}
	check("device-one", "owner/first", "git-upload-pack", true)
	check("device-one", "owner/second", "git-upload-pack", true)
	check("device-two", "owner/second", "git-upload-pack", true)
	check("device-two", "owner/first", "git-upload-pack", false)
	check("device-two", "owner/second", "git-receive-pack", false)
	page := c.call(t, "GET", "/api/v1/providers", "", 200)
	assertWireNoSecrets(t, page.Body.Bytes(), []string{credential})
	if err := c.r.db.QueryRow("SELECT count(*) FROM providers WHERE id=?", id).Scan(&count); err != nil || count != 1 {
		t.Fatal("the two repositories must reuse one stored platform")
	}
}

func TestAdminWireGenericGitUsernameConfig(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	id, _ := c.providerOfKind(t, "genericgit", map[string]any{"username": "svc-account"})
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]any{}}), 204)
	row, err := c.r.providerCredentialRow(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if row.config.Username != "" {
		t.Fatalf("clearing the username kept %q", row.config.Username)
	}
	t.Log("genericgit username is configurable and clearable over HTTP")
}

func (c *adminWireClient) providerOfKind(t *testing.T, kind string, config map[string]any) (string, string) {
	t.Helper()
	value := wireSyntheticCredential(t)
	response := c.call(t, "POST", "/api/v1/providers", wireJSON(t, map[string]any{
		"name": kind + "-cfg", "kind": kind, "base_url": "https://git.example.test/", "config": config, "credential": value,
	}), 201)
	return wireID(t, response), value
}
