// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；只用 t.TempDir 内独立数据库。
// 夹具均为合成占位数据；不得放入真实凭据，不得 t.Parallel 或共享数据库文件。
package sqlite_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	store "github.com/bloodarea/hufu/internal/store/sqlite"
	modernc "modernc.org/sqlite"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	// Spaces, URI delimiters and percent signs must remain literal path data.
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "hufu #1 & 100%.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return db
}

func mustExec(t *testing.T, db *sql.DB, statement string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), statement, args...); err != nil {
		t.Fatalf("fixture statement failed: %v", err)
	}
}

func scalarInt(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("scalar query: %v", err)
	}
	return n
}

func requireRejected(t *testing.T, err error, fragment string, code int) {
	t.Helper()
	if err == nil {
		t.Fatal("unsafe statement was accepted")
	}
	if !strings.Contains(err.Error(), fragment) {
		t.Fatalf("error %q does not contain %q", err, fragment)
	}
	var sqliteErr *modernc.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.Code() != code {
		t.Fatalf("expected SQLite extended code %d, got %v", code, err)
	}
	t.Logf("rejected as expected: %v", err)
}

func seedParents(t *testing.T, db *sql.DB) {
	t.Helper()
	mustExec(t, db, `INSERT INTO providers (id,name,kind,created_at,updated_at) VALUES ('provider-1','fixture','genericgit',1,1)`)
	mustExec(t, db, `INSERT INTO devices (id,name,pubkey_ed25519,fingerprint,created_at) VALUES ('device-1','fixture',?,'fixture-fingerprint',1)`, bytes.Repeat([]byte{1}, 32))
}

func TestMigrateIdempotent(t *testing.T) {
	db := openTestDB(t)
	mustExec(t, db, `INSERT INTO meta_config (key,value,updated_at) VALUES ('fixture','retained',1)`)
	const countTables = `SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`
	before := scalarInt(t, db, countTables)
	for i := 0; i < 2; i++ {
		if err := store.Migrate(t.Context(), db); err != nil {
			t.Fatalf("migration replay %d: %v", i+1, err)
		}
		// Additive migrations legitimately add tables, so the invariant is that a
		// replay changes nothing — the frozen baseline tables are asserted by name
		// immediately below.
		if got := scalarInt(t, db, countTables); got != before {
			t.Fatalf("migration replay %d: tables=%d before=%d, want unchanged", i+1, got, before)
		}
	}
	for _, table := range []string{"meta_config", "admin_auth", "providers", "devices", "device_bind_requests", "policies", "active_credentials", "audit_logs"} {
		if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table); got != 1 {
			t.Errorf("missing frozen table %s", table)
		}
	}
	indexes := []string{
		"idx_providers_kind_status", "idx_devices_status_exp", "idx_bind_req_status_exp",
		"idx_policies_lookup", "idx_credentials_device_status", "idx_credentials_expiry",
		"idx_credentials_retry", "idx_audit_ts", "idx_audit_device_ts", "idx_audit_decision_ts",
	}
	for _, index := range indexes {
		if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='index' AND name=? AND sql IS NOT NULL`, index); got != 1 {
			t.Errorf("missing frozen explicit index %s", index)
		}
	}
	// The authoritative DDL has 10 explicit indexes. UNIQUE / PRIMARY KEY also
	// create sqlite_autoindex_* entries, so the total index count is NOT 10.
	if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='index' AND sql IS NOT NULL`); got != len(indexes) {
		t.Errorf("explicit indexes=%d, want %d", got, len(indexes))
	}
	if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='index' AND name GLOB 'sqlite_autoindex_*'`); got == 0 {
		t.Error("expected implicit UNIQUE / PRIMARY KEY indexes")
	}
	for _, trigger := range []string{"audit_logs_no_update", "audit_logs_no_delete"} {
		if got := scalarInt(t, db, `SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name=?`, trigger); got != 1 {
			t.Errorf("missing frozen trigger %s", trigger)
		}
	}
	if got := scalarInt(t, db, `SELECT count(*) FROM meta_config WHERE key='fixture' AND value='retained'`); got != 1 {
		t.Error("replayed migration changed existing data")
	}
	t.Log("two migration replays: 8 tables, all 10 named indexes, 2 audit triggers; existing data retained")
}

func TestAuditLogsAppendOnly(t *testing.T) {
	for _, tc := range []struct{ name, statement string }{
		{"update", `UPDATE audit_logs SET reason='changed' WHERE id=1`},
		{"delete", `DELETE FROM audit_logs WHERE id=1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openTestDB(t)
			mustExec(t, db, `INSERT INTO audit_logs (ts,action,decision,reason) VALUES (1,'fixture','INFO','original')`)
			_, err := db.ExecContext(t.Context(), tc.statement)
			requireRejected(t, err, "append-only", 1811) // SQLITE_CONSTRAINT_TRIGGER / RAISE(ABORT)
			if got := scalarInt(t, db, `SELECT count(*) FROM audit_logs WHERE id=1 AND reason='original'`); got != 1 {
				t.Error("rejected operation changed the audit row")
			}
			// ABORT rejects only the statement: a later append must still work.
			mustExec(t, db, `INSERT INTO audit_logs (ts,action,decision) VALUES (2,'after-abort','INFO')`)
		})
	}
}

func TestForeignKeyDeleteRestrict(t *testing.T) {
	for _, tc := range []struct{ name, child, parent string }{
		{"policy_device", "policy", "devices"},
		{"policy_provider", "policy", "providers"},
		{"credential_device", "credential", "devices"},
		{"credential_provider", "credential", "providers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openTestDB(t)
			seedParents(t, db)
			if tc.child == "policy" {
				mustExec(t, db, `INSERT INTO policies (id,device_id,provider_id,resource_pattern,route_mode,created_at,updated_at) VALUES ('policy-1','device-1','provider-1','fixture/repo','proxy',1,1)`)
			} else {
				mustExec(t, db, `INSERT INTO active_credentials (id,credential_type,device_id,provider_id,resource,issued_at,expires_at) VALUES ('credential-1','short_token','device-1','provider-1','fixture/repo',1,2)`)
			}
			_, err := db.ExecContext(t.Context(), "DELETE FROM "+tc.parent)
			requireRejected(t, err, "FOREIGN KEY constraint failed", 1811) // RESTRICT's immediate trigger abort.
			if got := scalarInt(t, db, "SELECT count(*) FROM "+tc.parent); got != 1 {
				t.Error("referenced parent was removed")
			}
		})
	}
}

func TestInvalidStatusRejected(t *testing.T) {
	for _, tc := range []struct{ name, statement string }{
		{"devices", `UPDATE devices SET status='invalid'`},
		{"providers", `UPDATE providers SET status='invalid'`},
		{"device_bind_requests", `UPDATE device_bind_requests SET status='invalid'`},
		{"active_credentials", `UPDATE active_credentials SET status='invalid'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openTestDB(t)
			seedParents(t, db)
			mustExec(t, db, `INSERT INTO device_bind_requests (id,code_hash,challenge_nonce_hash,pubkey_ed25519,fingerprint,expires_at,created_at) VALUES ('bind-1',?,?,?,'bind-fixture',2,1)`, make([]byte, 32), make([]byte, 32), make([]byte, 32))
			mustExec(t, db, `INSERT INTO active_credentials (id,credential_type,device_id,provider_id,resource,issued_at,expires_at) VALUES ('credential-1','short_token','device-1','provider-1','fixture/repo',1,2)`)
			_, err := db.ExecContext(t.Context(), tc.statement)
			requireRejected(t, err, "CHECK constraint failed", 275) // SQLITE_CONSTRAINT_CHECK
		})
	}
}

func TestDuplicateFingerprintRejected(t *testing.T) {
	db := openTestDB(t)
	seedParents(t, db)
	_, err := db.ExecContext(t.Context(), `INSERT INTO devices (id,name,pubkey_ed25519,fingerprint,created_at) VALUES ('device-2','fixture',?,'fixture-fingerprint',1)`, bytes.Repeat([]byte{2}, 32))
	requireRejected(t, err, "UNIQUE constraint failed: devices.fingerprint", 2067)
}

func TestInvalidPublicKeyLengthRejected(t *testing.T) {
	for _, length := range []int{0, 31, 33} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			db := openTestDB(t)
			_, err := db.ExecContext(t.Context(), `INSERT INTO devices (id,name,pubkey_ed25519,fingerprint,created_at) VALUES ('device-1','fixture',?,'fixture-fingerprint',1)`, make([]byte, length))
			requireRejected(t, err, "length(pubkey_ed25519) = 32", 275)
		})
	}
}

func TestInvalidTOTPNonceLengthRejected(t *testing.T) {
	for _, length := range []int{0, 11, 13} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			db := openTestDB(t)
			// This is a synthetic non-secret placeholder, not a usable password hash or seed.
			mustExec(t, db, `INSERT INTO admin_auth (id,username,password_hash,totp_secret_ciphertext,totp_nonce,updated_at) VALUES ('admin-1','fixture','not-a-usable-hash',?,?,1)`, []byte{1}, make([]byte, 12))
			_, err := db.ExecContext(t.Context(), `UPDATE admin_auth SET totp_nonce=? WHERE id='admin-1'`, make([]byte, length))
			requireRejected(t, err, "length(totp_nonce) = 12", 275)
		})
	}
}

func TestInvalidPolicyRouteModeRejected(t *testing.T) {
	db := openTestDB(t)
	seedParents(t, db)
	_, err := db.ExecContext(t.Context(), `INSERT INTO policies (id,device_id,provider_id,resource_pattern,route_mode,created_at,updated_at) VALUES ('policy-1','device-1','provider-1','fixture/repo','invalid',1,1)`)
	requireRejected(t, err, "route_mode IN ('proxy','short_token','vault_lease')", 275)
}

func TestEveryConnectionPragmas(t *testing.T) {
	db := openTestDB(t)
	const count = 6
	db.SetMaxOpenConns(count)
	db.SetMaxIdleConns(count)
	for round := 1; round <= 2; round++ {
		checkPoolConnections(t, db, round, count)
		// Discard all idle physical connections. Round 2 must exercise newly
		// created replacement connections, not just the first initialized pool.
		db.SetMaxIdleConns(0)
		db.SetMaxIdleConns(count)
	}
}

func checkPoolConnections(t *testing.T, db *sql.DB, round, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	type observation struct {
		conn                    *sql.Conn
		foreignKeys, sync, busy int
		journal                 string
		err                     error
	}
	results := make(chan observation, count)
	for i := 0; i < count; i++ {
		go func() {
			var o observation
			o.conn, o.err = db.Conn(ctx)
			if o.err == nil {
				o.err = o.conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&o.foreignKeys)
			}
			if o.err == nil {
				o.err = o.conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&o.journal)
			}
			if o.err == nil {
				o.err = o.conn.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&o.sync)
			}
			if o.err == nil {
				o.err = o.conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&o.busy)
			}
			results <- o // Keep the connection checked out until all are observed.
		}()
	}
	observed := make([]observation, 0, count)
	for i := 0; i < count; i++ {
		o := <-results
		observed = append(observed, o)
		if o.conn != nil {
			defer o.conn.Close()
		}
	}
	if got := db.Stats().InUse; got != count {
		t.Errorf("round %d held connections=%d, want %d distinct physical connections", round, got, count)
	}
	for i, o := range observed {
		if o.err != nil {
			t.Errorf("round %d connection %d: %v", round, i+1, o.err)
			continue
		}
		if o.foreignKeys != 1 || o.journal != "wal" || o.sync != 2 || o.busy != 5000 {
			t.Errorf("round %d connection %d: foreign_keys=%d journal_mode=%s synchronous=%d busy_timeout=%d", round, i+1, o.foreignKeys, o.journal, o.sync, o.busy)
		}
		t.Logf("round %d connection %d: foreign_keys=%d journal_mode=%s synchronous=%d busy_timeout=%d", round, i+1, o.foreignKeys, o.journal, o.sync, o.busy)
		// Exercise actual FK enforcement on every acquired connection as well.
		_, err := o.conn.ExecContext(ctx, `INSERT INTO policies (id,device_id,provider_id,resource_pattern,route_mode,created_at,updated_at) VALUES ('orphan','missing-device','missing-provider','fixture/repo','proxy',1,1)`)
		requireRejected(t, err, "FOREIGN KEY constraint failed", 787) // SQLITE_CONSTRAINT_FOREIGNKEY
	}
}

func TestOpenErrors(t *testing.T) {
	for _, path := range []string{"", ":memory:", filepath.Join(t.TempDir(), "missing-parent", "hufu.db")} {
		db, err := store.Open(t.Context(), path)
		if err == nil || db != nil {
			if db != nil {
				_ = db.Close()
			}
			t.Errorf("Open(%q) returned db=%v err=%v, want nil db and error", path, db, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "canceled.db"))
	if db != nil || !errors.Is(err, context.Canceled) {
		if db != nil {
			_ = db.Close()
		}
		t.Errorf("canceled Open returned db=%v err=%v", db, err)
	}
}
