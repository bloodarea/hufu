// Admin TOTP tests cover persistence and proof requirements.
package runtime

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
)

func TestOptionalTOTPPersistsAndRequiresBothProofs(t *testing.T) {
	c := newAdminWireClient(t)
	const password = "synthetic-optional-totp-password"
	if _, err := c.r.ProvisionPasswordAdmin(t.Context(), "test-admin", []byte(password), time.Now()); err != nil {
		t.Fatal(err)
	}
	const setup, policy = "/api/v1/settings/totp/setup", "/api/v1/settings/totp"
	c.call(t, "GET", setup, "", 403)
	c.call(t, "PUT", policy, `{"enabled":true,"code":"123456"}`, 403)
	step := func() {
		c.call(t, "POST", "/api/v1/auth/step-up", wireJSON(t, map[string]string{"password": password}), 204)
	}
	parseSeed := func(response string) string {
		var body struct {
			Seed string `json:"totp_seed"`
		}
		if err := json.Unmarshal([]byte(response), &body); err != nil || len(body.Seed) != 32 || strings.Contains(response, password) {
			t.Fatal("missing setup key or unexpected credential")
		}
		return body.Seed
	}
	step()
	seed := parseSeed(c.call(t, "GET", setup, "", 200).Body.String())
	if res := c.request("PUT", policy, `{"enabled":true,"code":"123456"}`, true, false); res.Code != 403 {
		t.Fatalf("missing CSRF: %d", res.Code)
	}
	c.call(t, "PUT", policy, `{"enabled":true,"code":"abc123"}`, 400)
	enable := wireJSON(t, map[string]any{"enabled": true, "code": totpCode(t, seed, time.Now())})
	second, _, err := admin.IssueSession(t.Context(), c.r.adminSessions, "test-admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.call(t, "PUT", policy, enable, 204)
	c.call(t, "GET", "/api/v1/session", "", 401)
	old := c.sid
	c.sid = second
	c.call(t, "GET", "/api/v1/session", "", 401)
	c.sid = old
	login := func(key, code string, status int, required bool) {
		t.Helper()
		out := c.call(t, "POST", "/api/v1/auth/login", wireJSON(t, map[string]string{"username": "test-admin", "password": key, "totp": code}), status)
		if strings.Contains(out.Body.String(), "totp_required") != required {
			t.Fatal("incorrect second factor prompt")
		}
		for _, cookie := range out.Result().Cookies() {
			if status != 204 {
				t.Fatal("failed authentication issued a cookie")
			}
			switch cookie.Name {
			case admin.SessionCookieName:
				c.sid = cookie
			case admin.CSRFCookieName:
				c.csrf = cookie
			}
		}
	}
	login("synthetic-invalid", "", 401, false)
	login(password, "", 401, true)
	login(password, totpCode(t, seed, time.Now()), http.StatusNoContent, false)
	step()
	c.call(t, "GET", setup, "", 409)
	disable := wireJSON(t, map[string]any{"enabled": false, "code": totpCode(t, seed, time.Now())})
	c.call(t, "PUT", policy, disable, 204)
	c.call(t, "GET", "/api/v1/session", "", 401)
	login(password, "", 204, false)
	step()
	if newSeed := parseSeed(c.call(t, "GET", setup, "", 200).Body.String()); newSeed == seed {
		t.Fatal("disabled authenticator remained enrolled")
	}
}
