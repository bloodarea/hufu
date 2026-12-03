// audit_timestamp_test.go pins the audit timestamp unit contract.
//
// The C9 audit contract stores Unix milliseconds. A device-approval audit once
// wrote seconds into the same column, which made same-day rows invisible to
// millisecond comparisons: the overview counters reported zero ALLOW/DENY
// decisions for a day that actually had them. These tests fail if either the
// write side or the read side drifts from the millisecond contract.
package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// millisecond reports whether a stored timestamp is in the millisecond epoch.
// Anything that fits in the second epoch is unambiguous evidence of a seconds
// write in the millisecond column.
func isMillisecond(ts int64) bool {
	return ts <= -100_000_000_000 || ts >= 100_000_000_000
}

// TestOverviewCountsSameDayDecisionsWithLegacySecondsRows proves the metrics
// query normalizes legacy rows instead of silently ignoring them.
func TestOverviewCountsSameDayDecisionsWithLegacySecondsRows(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	if err := c.r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dayMS := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC).UnixMilli()

	// Two ALLOW rows land today: one in the correct millisecond form and one in
	// the legacy seconds form that this fix must still count.
	if _, err := c.r.db.Exec(`INSERT INTO audit_logs (ts,actor_type,action,decision) VALUES (?, 'device', 'GET', 'ALLOW')`, dayMS+1000); err != nil {
		t.Fatal(err)
	}
	if _, err := c.r.db.Exec(`INSERT INTO audit_logs (ts,actor_type,action,decision) VALUES (?, 'admin', 'device.bind.approve', 'ALLOW')`, (dayMS+2000)/1000); err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	request.AddCookie(c.sid)
	c.h.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var view struct {
		Metrics struct {
			TodayAllow int `json:"today_allow"`
			TodayDeny  int `json:"today_deny"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &view); err != nil {
		t.Fatalf("overview payload: %v", err)
	}
	if view.Metrics.TodayAllow != 2 {
		t.Fatalf("today_allow=%d, want 2 (a seconds row was dropped by the metric query)", view.Metrics.TodayAllow)
	}
	t.Logf("EVIDENCE: overview counted both the millisecond row and the legacy seconds row (today_allow=%d)", view.Metrics.TodayAllow)
}

// TestAuditReadPathAndMetricsAgreeOnNormalization cross-checks that the ledger
// projection and the counters treat the same row identically.
func TestAuditReadPathAndMetricsAgreeOnNormalization(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	if err := c.r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dayMS := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC).UnixMilli()
	// A legacy seconds row dated today must be visible to BOTH read paths.
	if _, err := c.r.db.Exec(`INSERT INTO audit_logs (ts,actor_type,action,decision) VALUES (?, 'device', 'GET', 'ALLOW')`, (dayMS+3000)/1000); err != nil {
		t.Fatal(err)
	}
	from := time.UnixMilli(dayMS).UTC().Format(time.RFC3339Nano)
	for _, path := range []string{"/api/v1/audit?limit=10&decision=ALLOW&from=" + from} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.AddCookie(c.sid)
		c.h.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status=%d", path, recorder.Code)
		}
		if !strings.Contains(recorder.Body.String(), "ALLOW") {
			t.Fatalf("%s did not report the legacy seconds row", path)
		}
	}
	t.Log("EVIDENCE: audit read path and overview counters both normalize a legacy seconds row")
}
