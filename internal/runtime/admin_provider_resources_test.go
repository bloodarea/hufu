// Provider resource tests cover exact-name listing and provider scoping.
package runtime

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAdminProviderResourcesOnlyListsExactPlatformNames(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	app, credential := c.providerOfKind(t, "githubapp", map[string]any{"app_id": "77", "installation_id": 88, "repositories": map[string]int64{"team/alpha": 1, "team/beta": 2}})
	path := "/api/v1/providers/" + app + "/resources"
	if got := c.request("GET", path, "", false, false); got.Code != 401 {
		t.Fatalf("unauthenticated listing = %d", got.Code)
	}
	response := c.call(t, "GET", path+"?q=BETA", "", 200)
	var got providerResourceResult
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Complete || len(got.Items) != 1 || got.Items[0] != (providerResourceSuggestion{Name: "team/beta", Label: "team/beta", Source: "registered"}) || strings.Contains(response.Body.String(), credential) || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("catalog projection did not contain the one exact registered name only")
	}
	c.call(t, "GET", path+"?q="+strings.Repeat("a", 161), "", 400)
	c.call(t, "GET", "/api/v1/providers/absent/resources", "", 404)
}

func TestAdminProviderResourcesUsesPreviousExactNamesWithoutGranting(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	id, _ := c.provider(t, "private packages A")
	other, _ := c.provider(t, "private packages B")
	c.device(t, "catalog-device")
	for _, pair := range [][2]string{{id, "@scope/pkg"}, {id, "@scope/*"}, {other, "@scope/other"}} {
		c.call(t, "POST", "/api/v1/policies", wireJSON(t, map[string]any{"device_id": "catalog-device", "provider_id": pair[0], "resource_pattern": pair[1], "actions": []string{"npm:install"}, "route_mode": "proxy", "max_ttl_sec": 900, "enabled": true}), 201)
	}
	response := c.call(t, "GET", "/api/v1/providers/"+id+"/resources", "", 200)
	var got providerResourceResult
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Complete || len(got.Items) != 1 || got.Items[0].Name != "@scope/pkg" || got.Items[0].Source != "existing" {
		t.Fatalf("fallback projection=%+v", got)
	}
	var count int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM policies`).Scan(&count); err != nil || count != 3 {
		t.Fatal("listing modified grants")
	}
}

func TestAdminDeclaredResourcesAreProviderScopedAndNeverGrant(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	id, _ := c.provider(t, "declared A")
	other, _ := c.provider(t, "declared B")
	path := "/api/v1/providers/" + id + "/registered-resources"
	body := `{"names":["@team/new-package"]}`
	c.step(t, false)
	c.call(t, "POST", path, body, 403)
	c.step(t, true)
	if got := c.request("POST", path, body, true, false); got.Code != 403 {
		t.Fatalf("CSRF guard=%d", got.Code)
	}
	c.call(t, "POST", path, `{"names":["@team/new-package","@team/*"]}`, 400)
	if got := c.call(t, "GET", path, "", 200).Body.String(); strings.TrimSpace(got) != "[]" {
		t.Fatal("invalid batch partially committed")
	}
	c.call(t, "POST", path, body, 204)
	c.call(t, "POST", path, body, 204)
	response := c.call(t, "GET", "/api/v1/providers/"+id+"/resources", "", 200)
	var result providerResourceResult
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 1 || result.Items[0].Name != "@team/new-package" || result.Items[0].Source != "declared" {
		t.Fatalf("catalog=%+v", result)
	}
	response = c.call(t, "GET", "/api/v1/providers/"+other+"/resources", "", 200)
	if strings.Contains(response.Body.String(), "@team/new-package") {
		t.Fatal("cross-provider name leakage")
	}
	var count int
	if err := c.r.db.QueryRow("SELECT count(*) FROM policies").Scan(&count); err != nil || count != 0 {
		t.Fatal("registration created permission")
	}
	c.device(t, "declared-device")
	c.call(t, "POST", "/api/v1/policies", wireJSON(t, map[string]any{"device_id": "declared-device", "provider_id": id, "resource_pattern": "@team/new-package", "actions": []string{"npm:publish"}, "route_mode": "proxy", "max_ttl_sec": 900, "enabled": true}), 201)
	c.call(t, "DELETE", path, `{"name":"@team/new-package"}`, 204)
	if got := c.call(t, "GET", path, "", 200).Body.String(); strings.TrimSpace(got) != "[]" {
		t.Fatal("name not removed")
	}
	if err := c.r.db.QueryRow("SELECT count(*) FROM policies").Scan(&count); err != nil || count != 1 {
		t.Fatal("removal changed permission")
	}
	c.call(t, "PUT", "/api/v1/providers/"+id+"/config", `{"config":{"driver":"oci"}}`, 409)
}
