// Model provider tests cover origin pinning and repository boundaries.
package runtime

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

func TestAdminModelProvidersStayOnTheirOrigin(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	device := "model-approval"
	c.device(t, device)
	for _, driver := range []string{"huggingface", "modelscope"} {
		t.Run(driver, func(t *testing.T) {
			input := map[string]any{"name": driver, "kind": "registry", "base_url": "https://wrong.example", "credential": "", "config": map[string]string{"driver": driver}}
			c.call(t, http.MethodPost, "/api/v1/providers", wireJSON(t, input), http.StatusBadRequest)
			input["base_url"] = modelOrigin(driver)
			created := c.call(t, http.MethodPost, "/api/v1/providers", wireJSON(t, input), http.StatusCreated)
			id := wireID(t, created)
			check := func(configured bool, secret string) {
				output := c.call(t, http.MethodGet, "/api/v1/providers", "", http.StatusOK).Body.Bytes()
				if secret != "" && strings.Contains(string(output), secret) {
					t.Fatal("model credential was returned")
				}
				var list []adminProviderView
				if err := json.Unmarshal(output, &list); err != nil {
					t.Fatal(err)
				}
				for _, row := range list {
					if row.ID == id {
						if row.Configured != configured || row.Config.Driver != driver || row.BaseURL != modelOrigin(driver) {
							t.Fatal("incorrect model provider projection")
						}
						return
					}
				}
				t.Fatal("provider missing")
			}
			check(false, "")
			token := credentialTestValue(t)
			c.call(t, http.MethodPut, "/api/v1/providers/"+id+"/credentials", wireJSON(t, map[string]string{"credential": token}), http.StatusNoContent)
			check(true, token)
			c.call(t, http.MethodPut, "/api/v1/providers/"+id+"/config", wireJSON(t, map[string]any{"config": map[string]string{"driver": "npm"}}), http.StatusConflict)
			policy := map[string]any{"device_id": device, "provider_id": id, "resource_pattern": "team/model", "actions": []string{"model:download"}, "route_mode": "proxy", "max_ttl_sec": 60, "enabled": true}
			c.call(t, http.MethodPost, "/api/v1/policies", wireJSON(t, policy), http.StatusCreated)
			policy["resource_pattern"] = "team/*"
			c.call(t, http.MethodPost, "/api/v1/policies", wireJSON(t, policy), http.StatusBadRequest)
		})
	}
}
func TestModelRedirectGuardKeepsRepoBoundary(t *testing.T) {
	parse := func(s string) *url.URL {
		t.Helper()
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	base := parse("https://huggingface.co")
	guard := modelRedirectGuard("huggingface", base, resource.Resource("team/repo"))
	start := parse("https://huggingface.co/team/repo/resolve/main/config.json")
	cache := parse("https://huggingface.co/api/resolve-cache/models/team/repo/0123456789abcdef0123456789abcdef01234567/config.json")
	if !guard(start, cache) {
		t.Fatal("same repository cache route was refused")
	}
	if !guard(start, parse(cache.String()+"?etag=%220123456789abcdef0123456789abcdef01234567%22")) {
		t.Fatal("official quoted etag was refused")
	}
	if guard(start, parse("https://huggingface.co/team/repo/resolve/main/alternate.json")) ||
		guard(start, parse(strings.Replace(cache.String(), "config.json", "alternate.json", 1))) {
		t.Fatal("redirect changed requested file inside the authorized repo")
	}
	if guard(start, parse("https://huggingface.co/team/other/resolve/main/config.json")) {
		t.Fatal("redirect left the authorized repo")
	}
	if guard(start, parse("https://huggingface.co/team/repo/resolve/main/config.json?download=true")) {
		t.Fatal("unnecessary origin query was forwarded")
	}
}
