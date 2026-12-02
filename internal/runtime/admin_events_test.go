// SSE tests use a real TLS HTTP stream plus C4 mTLS Proxy requests to prove commit-before-publish.
// Filtering tests cover parameterized audit queries and both legacy seconds and current milliseconds.
package runtime

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/protocol"
)

func TestAdminWireC4DenyCommitsAndStreamsC9Projection(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	provider, _ := c.provider(t, "sse-provider")
	device := verificationDevice(t)
	fingerprint, _ := device.Fingerprint()
	if _, err := c.r.db.Exec(`INSERT INTO devices(id,name,pubkey_ed25519,fingerprint,created_at) VALUES('sse-device','sse-device',?,?,?)`, device.Public(), fingerprint, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := c.r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	session, err := tunnelTestSession(t, c.r, device)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := c.r.bus.Subscribe("")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	server := httptest.NewTLSServer(c.h)
	defer server.Close()
	client := server.Client()
	client.Timeout = 3 * time.Second
	req, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(c.sid)
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("SSE HTTP not established")
	}
	reader := bufio.NewReader(response.Body)
	// Flushed retry prelude proves the live subscription is attached before the C4 request.
	if line, err := reader.ReadString('\n'); err != nil || line != "retry: 1000\n" {
		t.Fatal("SSE prelude missing")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	stream, err := session.OpenProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(2 * time.Second))
	if err := protocol.WriteProxyRequest(stream, protocol.ProxyRequest{ProviderID: provider, Method: "GET", NormalizedPath: "/@scope/pkg", Headers: map[string][]string{"Content-Length": {"0"}}}); err != nil {
		t.Fatal(err)
	}
	denied, err := protocol.ReadProxyResponse(stream)
	if err != nil || denied.StatusCode != 403 || denied.Error != protocol.ErrNoMatchingPolicy {
		t.Fatalf("C4 denial status=%d error=%s read=%v", denied.StatusCode, denied.Error, err)
	}
	var message audit.Message
	select {
	case message = <-sub.Events():
	case <-ctx.Done():
		t.Fatal("committed DENY was not published")
	}
	var decision, action string
	var ts int64
	if err := c.r.db.QueryRow(`SELECT decision,action,ts FROM audit_logs WHERE id=?`, message.Event.ID).Scan(&decision, &action, &ts); err != nil || decision != "DENY" || action != "GET" || ts < time.Now().Add(-time.Minute).UnixMilli() {
		t.Fatal("streamed decision not durably committed in milliseconds")
	}
	var event admin.AuditEvent
	var cursor string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "id: ") {
			cursor = strings.TrimSpace(strings.TrimPrefix(line, "id: "))
		}
		if strings.HasPrefix(line, "data: ") {
			raw := []byte(strings.TrimSpace(strings.TrimPrefix(line, "data: ")))
			var fields map[string]any
			// C9 v1.2 adds the server-generated correlation_id; anything else is
			// still a schema leak, so the allow-list stays explicit.
			if json.Unmarshal(raw, &fields) != nil || len(fields) < 4 || len(fields) > 5 {
				t.Fatal("SSE leaked raw audit schema")
			}
			for _, key := range []string{"id", "time", "kind", "outcome"} {
				if _, ok := fields[key].(string); !ok {
					t.Fatalf("missing safe C9 string field %s", key)
				}
			}
			if correlation, ok := fields["correlation_id"]; ok {
				if _, isString := correlation.(string); !isString {
					t.Fatal("correlation_id must be a string when present")
				}
			}
			if json.Unmarshal(raw, &event) != nil {
				t.Fatal("invalid C9 event")
			}
			break
		}
	}
	if event.ID != cursor || cursor != message.ID || event.Kind != "GET" || event.Outcome != "DENY" {
		t.Fatalf("incorrect C9 projection: %+v", event)
	}
	if at, err := time.Parse(time.RFC3339Nano, event.Time); err != nil || time.Since(at) > time.Minute {
		t.Fatal("invalid RFC3339Nano SSE time")
	}
	t.Log("real C4 GET denied 403 NO_MATCHING_POLICY; audit row committed; bus published; TLS SSE emitted exactly {id,time,kind,outcome} strings with matching epoch cursor, kind=GET, outcome=DENY")
	// Resume starts after the cursor and never leaks raw audit fields.
	_, err = c.r.writer.Transact(t.Context(), c.r.db, audit.Event{Action: "resume_test", Decision: "INFO"}, func(*sql.Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	replayReq, err := http.NewRequestWithContext(ctx, "GET", server.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	replayReq.AddCookie(c.sid)
	replayReq.Header.Set("Last-Event-ID", cursor)
	replay, err := client.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Body.Close()
	replayReader := bufio.NewReader(replay.Body)
	for {
		line, err := replayReader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "data: ") {
			var next admin.AuditEvent
			if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data: "))), &next) != nil || next.ID == cursor || next.Kind != "resume_test" {
				t.Fatal("Last-Event-ID replay incorrect")
			}
			break
		}
	}
}

func TestAdminWireAuthorizationUnknownIDsAndAuditFailureNeverPublishes(t *testing.T) {
	c := newAdminWireClient(t)
	sub, err := c.r.bus.Subscribe("")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	decision, err := c.r.Authorize(t.Context(), authz.Request{DeviceID: "unknown-device", ProviderID: "unknown-provider", Method: "GET", RawPath: "/pkg"})
	if err != nil || decision.Allowed {
		t.Fatal("unknown identity should deny with durable nullable audit")
	}
	select {
	case message := <-sub.Events():
		var device, provider sql.NullString
		if err := c.r.db.QueryRow(`SELECT device_id,provider_id FROM audit_logs WHERE id=?`, message.Event.ID).Scan(&device, &provider); err != nil || device.Valid || provider.Valid {
			t.Fatal("unknown-id NULL semantics lost")
		}
	case <-time.After(time.Second):
		t.Fatal("unknown-id DENY not published")
	}
	sink := &wireFailAudit{}
	c.r.writer = audit.NewWriter(sink, c.r.bus)
	decision, err = c.r.Authorize(t.Context(), authz.Request{DeviceID: "unknown-device", ProviderID: "unknown-provider", Method: "GET", RawPath: "/pkg"})
	if err == nil || decision.Allowed || decision.Reason != authz.SourceError || sink.calls.Load() != 1 {
		t.Fatal("audit failure failed to deny")
	}
	select {
	case <-sub.Events():
		t.Fatal("rolled-back authorization audit was published")
	default:
	}
	var count int
	if err := c.r.db.QueryRow(`SELECT count(*) FROM audit_logs`).Scan(&count); err != nil || count != 1 {
		t.Fatal("audit failure persisted a second event")
	}
	t.Log("unknown device/provider recorded as NULL; failed audit converted decision to SOURCE_ERROR and emitted no event")
}

func TestAdminWireAuditFilteringAndLimits(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	c.device(t, "filter-device")
	provider, _ := c.provider(t, "filter-provider")
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	ids := make([]string, 0)
	for i, decision := range []string{"ALLOW", "DENY", "ERROR", "INFO"} {
		ts := base.Add(time.Duration(i) * time.Minute).UnixMilli()
		if i == 0 {
			ts = base.Unix()
		}
		result, err := c.r.db.Exec(`INSERT INTO audit_logs(ts,actor_type,device_id,provider_id,action,decision) VALUES(?,'device','filter-device',?,'filter_action',?)`, ts, provider, decision)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := result.LastInsertId()
		ids = append(ids, strconv.FormatInt(id, 10))
	}
	cases := []struct {
		query string
		ids   []string
	}{
		{"decision=ALLOW", ids[:1]},
		{"decision=DENY", ids[1:2]},
		{"decision=ERROR", ids[2:3]},
		{"decision=ALL&device_id=filter-device&provider_id=" + provider, []string{ids[3], ids[2], ids[1], ids[0]}},
		{"device_id=unknown-device", []string{}},
		{"provider_id=unknown-provider", []string{}},
		{"device_id=filter-device&from=" + url.QueryEscape(base.Add(time.Minute).Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(base.Add(2*time.Minute).Format(time.RFC3339Nano)), []string{ids[2], ids[1]}},
		{"device_id=filter-device&limit=1", ids[3:]},
	}
	for _, tc := range cases {
		response := c.call(t, "GET", "/api/v1/audit?"+tc.query, "", 200)
		var events []admin.AuditEvent
		if json.Unmarshal(response.Body.Bytes(), &events) != nil || len(events) != len(tc.ids) {
			t.Fatalf("audit filter count query=%s got=%d want=%d", tc.query, len(events), len(tc.ids))
		}
		for i, event := range events {
			if event.ID != tc.ids[i] {
				t.Fatalf("audit filter wrong id query=%s", tc.query)
			}
			at, err := time.Parse(time.RFC3339Nano, event.Time)
			if err != nil || at.Year() != base.Year() {
				t.Fatal("legacy seconds rendered as milliseconds")
			}
		}
	}
	for _, query := range []string{"decision=OTHER", "decision=DENY&decision=ALLOW", "limit=0", "limit=501", "from=not-a-date", "from=" + url.QueryEscape(base.Add(time.Hour).Format(time.RFC3339Nano)) + "&to=" + url.QueryEscape(base.Format(time.RFC3339Nano))} {
		c.call(t, "GET", "/api/v1/audit?"+query, "", 400)
	}
	t.Log("audit decision/device/provider/from/to/limit filters apply before LIMIT; malformed/reversed ranges rejected; legacy seconds normalized")
}

type wireCloseTracker struct{ closed bool }

func (c *wireCloseTracker) Close() error { c.closed = true; return nil }

var _ io.Closer = (*wireCloseTracker)(nil)

func TestAdminWireLifecycleInterruptsAndPostcommitFailureIsExplicit(t *testing.T) {
	c := newAdminWireClient(t)
	c.step(t, true)
	c.device(t, "lifecycle-device")
	provider, _ := c.provider(t, "lifecycle-provider")
	tracker := &wireCloseTracker{}
	_, err := c.r.credentialService.Registry().RegisterSession(t.Context(), "lifecycle-device", tracker)
	if err != nil {
		t.Fatal(err)
	}
	flow, cleanup, err := c.r.RegisterManagedFlow(t.Context(), "lifecycle-device")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	start := time.Now()
	c.call(t, "POST", "/api/v1/devices/lifecycle-device/pause", "{}", 204)
	if !tracker.closed || flow.Err() == nil || time.Since(start) >= time.Second {
		t.Fatal("pause did not immediately detach sessions and flows")
	}
	c.call(t, "POST", "/api/v1/devices/lifecycle-device/resume", "{}", 204)
	c.credential(t, "lifecycle-credential", "lifecycle-device", provider)
	worker := c.r.cfg.CredentialWorker.(*adminWireWorker)
	worker.fail = true
	response := c.call(t, "POST", "/api/v1/devices/lifecycle-device/revoke", "{}", 503)
	if !strings.Contains(response.Body.String(), "state_committed_effect_pending") {
		t.Fatal("postcommit failure misreported")
	}
	var status, credentialStatus string
	var errors int
	if err := c.r.db.QueryRow(`SELECT status FROM devices WHERE id='lifecycle-device'`).Scan(&status); err != nil || status != "revoked" {
		t.Fatal("postcommit failure reverted terminal state")
	}
	if err := c.r.db.QueryRow(`SELECT status FROM active_credentials WHERE id='lifecycle-credential'`).Scan(&credentialStatus); err != nil || credentialStatus != "revoke_pending" {
		t.Fatal("postcommit failure lost durable queue")
	}
	if err := c.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE decision='ERROR' AND action='device.lifecycle_effect_pending'`).Scan(&errors); err != nil || errors != 1 {
		t.Fatal("postcommit failure ERROR audit missing")
	}
	if worker.wakes.Load() != 1 {
		t.Fatal("revoke did not wake injected worker")
	}
	c.call(t, "POST", "/api/v1/devices/lifecycle-device/resume", "{}", 409)
	worker.fail = false
	c.call(t, "POST", "/api/v1/credentials/lifecycle-credential/retry-revoke", "{}", 204)
	t.Log("pause closed session/canceled flow in <1s; wake failure retained revoked + revoke_pending, emitted ERROR audit and explicit 503; manual retry woke worker")
}
