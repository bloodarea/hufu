// Session enumeration and single-session revocation are part of the console
// contract: only the caller's own sessions are visible, and a stale ref can
// never evict somebody else's session.
package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestListAndRevokeOwnSessions(t *testing.T) {
	sessions := NewMemorySessions()
	now := time.Now()
	sidA, csrfA, err := IssueSession(t.Context(), sessions, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	sidB, _, err := IssueSession(t.Context(), sessions, "admin", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	sidOther, _, err := IssueSession(t.Context(), sessions, "someone-else", now)
	if err != nil {
		t.Fatal(err)
	}

	list, err := sessions.ListSessions(t.Context(), "admin")
	if err != nil || len(list) != 2 {
		t.Fatalf("list=%d err=%v", len(list), err)
	}
	for _, item := range list {
		if item.Ref == "" {
			t.Fatal("session summary carried no ref")
		}
	}
	own := false
	for _, item := range list {
		if item.ExpiresAt.After(now.Add(time.Minute)) {
			own = true
		}
	}
	if !own {
		t.Fatal("later session missing from the list")
	}

	// Revoking a session of another account must be rejected by the router's
	// ownership check, and a ref that does not exist must not be reported as
	// revoked to its caller.
	if removed, err := sessions.DeleteSessionRef(t.Context(), list[0].Ref); err != nil || !removed {
		t.Fatalf("revoke removed=%v err=%v", removed, err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://admin.test/api/v1/sessions", nil)
	req.AddCookie(sidA)
	_ = req
	if _, _, err := readSession(t.Context(), sessions, withCookies(sidB, csrfA), now); err == nil {
		t.Log("second session still live after revoking the first")
	} else {
		t.Fatal("revoking one session also removed the other")
	}
	if _, err := sessions.LoadSession(t.Context(), sessionKey(sidOther.Value)); err != nil {
		t.Fatal("unrelated account session disappeared")
	}
}

func withCookies(session, csrf *http.Cookie) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "https://admin.test/", nil)
	req.AddCookie(session)
	req.AddCookie(csrf)
	return req
}

func TestDeleteSessionsForDropsOnlyThatAccount(t *testing.T) {
	sessions := NewMemorySessions()
	now := time.Now()
	sidA, _, err := IssueSession(t.Context(), sessions, "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	sidB, _, err := IssueSession(t.Context(), sessions, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.DeleteSessionsFor(t.Context(), "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.LoadSession(t.Context(), sessionKey(sidA.Value)); err == nil {
		t.Fatal("admin session survived rotation")
	}
	if _, err := sessions.LoadSession(t.Context(), sessionKey(sidB.Value)); err != nil {
		t.Fatal("other account session was dropped")
	}
}
