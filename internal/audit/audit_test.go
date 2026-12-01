// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；只用合成敏感样本，失败消息不回显样本。
package audit_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

func TestRedactPatterns(t *testing.T) {
	cases := []struct{ name, input, raw string }{
		{"Bearer", "prefix Bearer synthetic-bearer suffix", "synthetic-bearer"},
		{"Basic", "Basic dGVzdDpmaXh0dXJl", "dGVzdDpmaXh0dXJl"},
		{"TokenQuery", "/path?token=synthetic-query&mode=read", "synthetic-query"},
		{"AccessHeader", "x-access-token: synthetic-access", "synthetic-access"},
		{"AccessAssignment", "x-access-token=synthetic-access", "synthetic-access"},
		{"Authorization", "Authorization: Custom synthetic-auth", "synthetic-auth"},
		{"AuthorizationJSON", `{"Authorization":"Custom synthetic-json"}`, "synthetic-json"},
		{"FoldedHeader", "Authorization: Custom\r\n synthetic-folded", "synthetic-folded"},
		{"GitHubPAT", "ghp_syntheticfixture", "ghp_syntheticfixture"},
		{"GitHubFineGrained", "github_pat_synthetic_fixture", "github_pat_synthetic_fixture"},
		{"JWT", "eyJmaXh0dXJlIjoxfQ.eyJzdWIiOiJ0ZXN0In0.c3ludGhldGlj", "eyJmaXh0dXJlIjoxfQ.eyJzdWIiOiJ0ZXN0In0.c3ludGhldGlj"},
		{"Cookie", "Cookie: session=synthetic-cookie; csrftoken=synthetic-csrf", "synthetic-cookie"},
		{"CSRF", "X-CSRF-Token: synthetic-csrf", "synthetic-csrf"},
		{"QuotedToken", `token="synthetic quoted value"`, "synthetic quoted value"},
		{"SessionValue", "session=synthetic-session", "synthetic-session"},
		{"CSRFValue", "csrf=synthetic-csrf-value", "synthetic-csrf-value"},
		{"PrivateKey", "-----BEGIN PRIVATE KEY-----\nsynthetic-material\n-----END PRIVATE KEY-----", "synthetic-material"},
		{"IncompletePrivateKey", "-----BEGIN RSA PRIVATE KEY-----\nsynthetic-unfinished", "synthetic-unfinished"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := audit.Redact(tc.input)
			if strings.Contains(got, tc.raw) {
				t.Fatal("sensitive substring survived")
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatal("redaction marker missing")
			}
			if audit.Redact(got) != got {
				t.Fatal("redaction is not idempotent")
			}
		})
	}
	for _, safe := range []string{"approve owner/repo read", "127.0.0.1", "10.0.0.1"} {
		if audit.Redact(safe) != safe {
			t.Fatal("safe metadata changed")
		}
	}
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal("open real SQLite failed")
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal("count failed")
	}
	return n
}

func business(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO meta_config(key,value,updated_at) VALUES ('privileged','enabled',1)`)
	return err
}

type failingSink struct{ seen bool }

func (s *failingSink) Insert(_ context.Context, _ *sql.Tx, e audit.Event) (audit.Event, error) {
	s.seen = !strings.Contains(e.Action, "synthetic") && !strings.Contains(e.Resource, "synthetic") && !strings.Contains(e.Reason, "synthetic")
	return audit.Event{}, errors.New("driver may echo opaque sensitive material")
}

func TestAuditFailureBlocksPrivilegedWrite(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	sink := &failingSink{}
	bus := audit.NewBus(8, 8)
	sub, _ := bus.Subscribe("")
	defer sub.Close()
	writer := audit.NewWriter(sink, bus)
	_, err := writer.Transact(ctx, db, audit.Event{Action: "Bearer synthetic-action", Resource: "token=synthetic-resource", Reason: "Basic synthetic-reason"}, func(tx *sql.Tx) error { return business(ctx, tx) })
	if !errors.Is(err, audit.ErrPersistence) {
		t.Fatal("caller did not receive persistence failure")
	}
	if !sink.seen {
		t.Fatal("sink received unsanitized fields")
	}
	if strings.Contains(err.Error(), "opaque") {
		t.Fatal("driver text leaked")
	}
	if count(t, db, "SELECT count(*) FROM meta_config") != 0 || count(t, db, "SELECT count(*) FROM audit_logs") != 0 {
		t.Fatal("failed privileged write committed")
	}
	select {
	case <-sub.Events():
		t.Fatal("failed transaction published")
	default:
	}
}

func TestAppendTxFailureCannotBeCommitted(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal("begin failed")
	}
	if business(ctx, tx) != nil {
		t.Fatal("business write failed")
	}
	_, err = audit.NewWriter(&failingSink{}, nil).AppendTx(ctx, tx, audit.Event{Action: "approve"})
	if !errors.Is(err, audit.ErrPersistence) {
		t.Fatal("missing persistence error")
	}
	if !errors.Is(tx.Commit(), sql.ErrTxDone) {
		t.Fatal("caller could commit after audit failure")
	}
	if count(t, db, "SELECT count(*) FROM meta_config") != 0 {
		t.Fatal("business write survived rollback")
	}
}

func TestSQLiteTransactionRedactionAndCommitPublication(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	bus := audit.NewBus(8, 8)
	sub, _ := bus.Subscribe("")
	defer sub.Close()
	input := audit.Event{Action: "Bearer synthetic-action", Resource: "token=synthetic-resource", Reason: "Authorization: Custom synthetic-reason", ActorType: "admin", Decision: "ALLOW", CorrelationID: "request-1", BytesIn: 12, BytesOut: 34, LatencyMS: 5}
	e, err := audit.NewWriter(audit.SQLiteSink{}, bus).Transact(ctx, db, input, func(tx *sql.Tx) error {
		select {
		case <-sub.Events():
			t.Fatal("published before commit")
		default:
		}
		return business(ctx, tx)
	})
	if err != nil || e.ID < 1 || e.TS == 0 {
		t.Fatal("real append failed")
	}
	if count(t, db, "SELECT count(*) FROM meta_config") != 1 {
		t.Fatal("business write not committed")
	}
	var action, resource, reason string
	if db.QueryRow("SELECT action,resource,reason FROM audit_logs WHERE id=?", e.ID).Scan(&action, &resource, &reason) != nil {
		t.Fatal("audit not committed")
	}
	for _, v := range []string{action, resource, reason, fmt.Sprint(input), fmt.Sprintf("%#v", input), fmt.Sprintf("%+v", &input)} {
		if strings.Contains(v, "synthetic-") {
			t.Fatal("sensitive field escaped boundary")
		}
	}
	encoded, _ := json.Marshal(input)
	if strings.Contains(string(encoded), "synthetic-") {
		t.Fatal("JSON leaked")
	}
	message := receive(t, sub)
	if message.Event.ID != e.ID || count(t, db, "SELECT count(*) FROM audit_logs") != 1 {
		t.Fatal("publication did not reflect committed event")
	}
}

func TestSQLiteSinkFailureRollsBackBusiness(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	_, err := audit.NewWriter(audit.SQLiteSink{}, nil).Transact(ctx, db, audit.Event{Action: "approve", Decision: "INVALID"}, func(tx *sql.Tx) error { return business(ctx, tx) })
	if !errors.Is(err, audit.ErrPersistence) || count(t, db, "SELECT count(*) FROM meta_config") != 0 {
		t.Fatal("real SQLite constraint failure did not fail closed")
	}
}

func TestBusinessAndCommitFailuresNeverPublish(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	bus := audit.NewBus(8, 8)
	sub, _ := bus.Subscribe("")
	defer sub.Close()
	writer := audit.NewWriter(audit.SQLiteSink{}, bus)
	_, err := writer.Transact(ctx, db, audit.Event{Action: "approve"}, func(tx *sql.Tx) error { _ = business(ctx, tx); return errors.New("synthetic failure") })
	if !errors.Is(err, audit.ErrOperation) {
		t.Fatal("missing business error")
	}
	_, err = db.Exec(`CREATE TABLE deferred_business (parent TEXT REFERENCES meta_config(key) DEFERRABLE INITIALLY DEFERRED)`)
	if err != nil {
		t.Fatal("create deferred constraint failed")
	}
	_, err = writer.Transact(ctx, db, audit.Event{Action: "approve"}, func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO deferred_business(parent) VALUES ('missing')`)
		return e
	})
	if !errors.Is(err, audit.ErrTransaction) {
		t.Fatal("commit failure not returned")
	}
	if count(t, db, "SELECT count(*) FROM audit_logs") != 0 || count(t, db, "SELECT count(*) FROM deferred_business") != 0 {
		t.Fatal("failed commit persisted data")
	}
	select {
	case <-sub.Events():
		t.Fatal("failed operation published")
	default:
	}
}

func TestAppendOnlyTriggersAndNoMutationAPI(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	_, err := audit.NewWriter(audit.SQLiteSink{}, nil).Transact(ctx, db, audit.Event{Action: "approve"}, func(*sql.Tx) error { return nil })
	if err != nil {
		t.Fatal("append failed")
	}
	for _, query := range []string{"UPDATE audit_logs SET reason='changed'", "DELETE FROM audit_logs"} {
		if _, err := db.Exec(query); err == nil {
			t.Fatal("audit mutation unexpectedly permitted")
		}
	}
	if count(t, db, "SELECT count(*) FROM audit_logs") != 1 {
		t.Fatal("audit chain changed")
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal("source inspection failed")
	}
	insertFound := false
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, 0)
		if err != nil {
			t.Fatal("source parse failed")
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if fn, ok := node.(*ast.FuncDecl); ok && fn.Name.IsExported() {
				name := strings.ToLower(fn.Name.Name)
				for _, term := range []string{"delete", "remove", "purge", "clear", "truncate", "update"} {
					if strings.Contains(name, term) {
						t.Fatal("exported mutation API detected")
					}
				}
			}
			if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				text := strings.ToUpper(lit.Value)
				if strings.Contains(text, "INSERT INTO AUDIT_LOGS") {
					insertFound = true
				}
				for _, term := range []string{"UPDATE AUDIT_LOGS", "DELETE FROM AUDIT_LOGS", "TRUNCATE", "DROP TABLE"} {
					if strings.Contains(text, term) {
						t.Fatal("production mutation statement detected")
					}
				}
			}
			return true
		})
	}
	if !insertFound {
		t.Fatal("insert-only storage path missing")
	}
}
