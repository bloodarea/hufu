// Admin provider connectivity tests cover saved-URL probing.
package runtime

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/proxy"
)

func TestAdminProviderConnectivityUsesSavedURLOnly(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	secret := wireSyntheticCredential(t)
	provider := wireID(t, c.call(t, "POST", "/api/v1/providers", wireJSON(t, map[string]any{"name": "private fixture", "kind": "genericgit", "base_url": "https://127.0.0.1:1", "credential": secret}), 201))
	endpoint := "/api/v1/providers/" + provider + "/connectivity"
	if got := c.request("POST", endpoint, "", false, true); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated probe HTTP %d", got.Code)
	}
	if got := c.request("POST", endpoint, "", true, false); got.Code != http.StatusForbidden {
		t.Fatalf("CSRF missing probe HTTP %d", got.Code)
	}
	c.call(t, "POST", endpoint, `{"url":"https://new-target.invalid"}`, 400)
	reply := c.call(t, "POST", endpoint, "", 200)
	var receipt proxy.ConnectionReceipt
	if json.Unmarshal(reply.Body.Bytes(), &receipt) != nil || receipt.Outcome != "private_address" || receipt.HTTPStatus != 0 || strings.Contains(reply.Body.String(), secret) || strings.Contains(reply.Body.String(), "127.0.0.1") {
		t.Fatal("connectivity result must be an anonymous, bounded receipt for the saved endpoint")
	}
}
