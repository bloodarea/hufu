// Desktop grant regressions exercise one-use, expiry, replacement and denial without real credentials.
package admin

import (
	"encoding/json"
	"testing"
	"time"
)

func TestNativeDesktopGrantRequiredAndSingleUse(t *testing.T) {
	store := &fakePasswordLogin{sealed: true}
	sec, clock := passwordSecurity(true, store)
	handler, err := sec.Handler(nil)
	if err != nil {
		t.Fatal(err)
	}
	request := requestFunc(handler) // deliberately no native helper
	anon := request("GET", "/api/v1/auth/csrf", "", "").Result().Cookies()[0]
	post := func(value string) int {
		body, _ := json.Marshal(map[string]string{"capability": value})
		return request("POST", "/api/v1/auth/desktop-session", string(body), anon.Value, anon).Code
	}
	if post("") != 401 {
		t.Fatal("ordinary HTTPS acquired native session")
	}
	old := sec.DesktopGrant.Issue(clock.Now())
	current := sec.DesktopGrant.Issue(clock.Now())
	if post(old) != 401 {
		t.Fatal("superseded grant accepted")
	}
	if post(current) != 200 {
		t.Fatal("native grant refused")
	}
	if post(current) != 401 {
		t.Fatal("grant reusable")
	}
	expired := sec.DesktopGrant.Issue(clock.Now())
	clock.t = clock.t.Add(3 * time.Minute)
	if post(expired) != 401 {
		t.Fatal("expired grant accepted")
	}
}
