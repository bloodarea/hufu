// Management contract regressions exercise paging, audit attribution and session-bound events with fixtures.
package runtime

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
)

func TestAdminManagementPaginationBoundaries(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	for i := 0; i < 201; i++ {
		c.device(t, fmt.Sprintf("page-device-%03d", i))
	}
	provider, _ := c.provider(t, "first-provider")
	other, _ := c.provider(t, "second-provider")
	for i := 0; i < 199; i++ {
		c.provider(t, fmt.Sprintf("additional-provider-%03d", i))
	}
	// The persisted rows are realistic but no upstream resource call is made.
	for i := 0; i < 501; i++ {
		id := fmt.Sprintf("page-policy-%03d", i)
		_, err := c.r.db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,enabled,created_at,updated_at) VALUES(?,'page-device-000',? ,?,'["npm:install"]','proxy',900,1,?,?)`, id, provider, fmt.Sprintf("@scope/pkg-%03d", i), i, i)
		if err != nil {
			t.Fatal(err)
		}
	}
	c.credential(t, "first-credential", "page-device-000", provider)
	c.credential(t, "second-credential", "page-device-001", other)
	cases := []struct {
		path, field string
		total, rows int
		next        bool
	}{
		{"/devices?limit=200", "devices", 201, 200, true},
		{"/devices?limit=200&offset=200", "devices", 201, 1, false},
		{"/devices?limit=1&q=PAGE-DEVICE-200", "devices", 1, 1, false},
		{"/devices?id=page-device-000", "devices", 1, 1, false},
		{"/devices?q=" + url.QueryEscape("%"), "devices", 0, 0, false},
		{"/policies?limit=500", "policies", 501, 500, true},
		{"/policies?limit=500&offset=500", "policies", 501, 1, false},
		{"/policies?id=page-policy-500", "policies", 1, 1, false},
		{"/providers?limit=200", "providers", 201, 200, true},
		{"/providers?limit=200&offset=200", "providers", 201, 1, false},
		{"/providers?id=" + other, "providers", 1, 1, false},
		{"/credentials?limit=1", "credentials", 2, 1, true},
		{"/credentials?provider_id=" + other, "credentials", 1, 1, false},
	}
	for _, tc := range cases {
		rec := c.call(t, "GET", "/api/v1"+tc.path, "", 200)
		var data map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		var total int
		var rows []json.RawMessage
		var next *int
		if json.Unmarshal(data["total"], &total) != nil || json.Unmarshal(data[tc.field], &rows) != nil || json.Unmarshal(data["next_offset"], &next) != nil || total != tc.total || len(rows) != tc.rows || (next != nil) != tc.next {
			t.Fatalf("%s total %d rows %d next %v", tc.path, total, len(rows), next)
		}
	}
	for _, query := range []string{"limit=0", "limit=501", "offset=-1", "offset=1&offset=2", "unknown=1"} {
		c.call(t, "GET", "/api/v1/devices?"+query, "", 400)
	}
}

func TestAdminAuditRestActorAndReferences(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	c.device(t, "audit-subject")
	provider, _ := c.provider(t, "audit-platform")
	_, err := c.r.db.Exec(`INSERT INTO audit_logs(ts,actor_type,device_id,provider_id,action,decision) VALUES(?,'device','audit-subject',?,'audit-case','ALLOW')`, time.Now().UnixMilli(), provider)
	if err != nil {
		t.Fatal(err)
	}
	rec := c.call(t, "GET", "/api/v1/audit?device_id=audit-subject&provider_id="+provider, "", 200)
	var rows []auditRowView
	if json.Unmarshal(rec.Body.Bytes(), &rows) != nil || len(rows) != 1 {
		t.Fatal("missing filtered audit row")
	}
	row := rows[0]
	if row.ActorType != "device" || row.DeviceID == nil || *row.DeviceID != "audit-subject" || row.ProviderID == nil || *row.ProviderID != provider {
		t.Fatal("audit attribution lost")
	}
}

func TestAdminEventStreamEndsOnSessionRevocationOrExpiry(t *testing.T) {
	for _, expire := range []bool{false, true} {
		t.Run(fmt.Sprintf("expire-%t", expire), func(t *testing.T) {
			c := newAdminWireClient(t)
			if expire {
				// Issue a session with an expiry close enough for a real timer test.
				sid, _, err := admin.IssueSession(t.Context(), c.r.adminSessions, "test-admin", time.Now().Add(-admin.SessionLifetime+2*time.Second))
				if err != nil {
					t.Fatal(err)
				}
				c.sid = sid
			}
			server := httptest.NewTLSServer(c.h)
			defer server.Close()
			client := server.Client()
			client.Timeout = 5 * time.Second
			req, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+"/api/v1/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(c.sid)
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			reader := bufio.NewReader(res.Body)
			if s, e := reader.ReadString('\n'); res.StatusCode != 200 || e != nil || s != "retry: 1000\n" {
				t.Fatalf("stream not connected: %d %v", res.StatusCode, e)
			}
			if !expire {
				if err := c.r.adminSessions.DeleteSession(t.Context(), admin.SessionKey(sha256.Sum256([]byte(c.sid.Value)))); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := io.ReadAll(reader); err != nil {
				t.Fatalf("stream did not close normally: %v", err)
			}
		})
	}
}

func TestAdminEventStreamExplicitGapErrors(t *testing.T) {
	c := newAdminWireClient(t)
	for _, tc := range []struct {
		cursor, code string
		status       int
	}{
		{"previous-epoch:1", "replay_unavailable", 409},
		{"not-a-cursor", "invalid_cursor", 400},
	} {
		req := httptest.NewRequest("GET", c.r.adminURL+"/api/v1/events", nil)
		req.AddCookie(c.sid)
		req.Header.Set("Last-Event-ID", tc.cursor)
		rec := httptest.NewRecorder()
		c.h.ServeHTTP(rec, req)
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.code) {
			t.Fatalf("cursor protocol: got %d", rec.Code)
		}
	}
}
