// The session routes are part of the frozen admin surface: listing is
// authenticated-only, revoking needs a fresh password recheck, and no response
// may carry a session cookie or store key.
package runtime

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
)

func sha256Sum(raw string) [32]byte { return sha256.Sum256([]byte(raw)) }

func TestAdminWireSessionsListAndRevoke(t *testing.T) {
	c := newAdminWireClient(t)
	_, _, err := admin.IssueSession(t.Context(), c.r.adminSessions, "test-admin", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	list := c.call(t, "GET", "/api/v1/sessions", "", 200)
	var sessions []admin.SessionSummary
	if err := json.Unmarshal(list.Body.Bytes(), &sessions); err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("sessions=%d", len(sessions))
	}
	if strings.Contains(list.Body.String(), "csrf") || strings.Contains(list.Body.String(), c.sid.Value) {
		t.Fatal("session projection leaked cookie material")
	}
	// Revoking without a step-up must fail closed and leave both sessions live.
	c.call(t, "DELETE", "/api/v1/sessions/"+sessions[0].Ref, "{}", 403)
	c.step(t, true)
	target := ""
	for _, item := range sessions {
		if item.ExpiresAt.After(sessions[0].ExpiresAt) {
			target = item.Ref
		}
	}
	if target == "" {
		t.Fatal("expected a later session to revoke")
	}
	c.call(t, "DELETE", "/api/v1/sessions/"+target, "{}", 204)
	// The operator's own session must survive revoking somebody else's.
	if _, err := c.r.adminSessions.LoadSession(t.Context(), admin.SessionKey(sha256Sum(c.sid.Value))); err != nil {
		t.Fatal("revoking another session signed the operator out")
	}
	if _, err := c.r.adminSessions.LoadSession(t.Context(), admin.SessionKey{}); err == nil {
		t.Fatal("empty session key resolved")
	}
	remaining, err := c.r.adminSessions.ListSessions(t.Context(), "test-admin")
	if err != nil || len(remaining) != 1 {
		t.Fatalf("remaining=%d err=%v", len(remaining), err)
	}
}
