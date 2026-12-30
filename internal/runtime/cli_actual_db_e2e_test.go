// CLI database e2e helpers exercise actual OpenBao and Postgres dynamic credentials.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const postgresLibPQProbe = `
import ctypes as c, json, sys
i=json.load(sys.stdin)
p=c.CDLL("libpq.so.5")
a=c.POINTER(c.c_char_p)
p.PQconnectdbParams.argtypes=(a,a,c.c_int)
p.PQconnectdbParams.restype=c.c_void_p
p.PQstatus.argtypes=(c.c_void_p,)
p.PQstatus.restype=c.c_int
p.PQexec.argtypes=(c.c_void_p,c.c_char_p)
p.PQexec.restype=c.c_void_p
p.PQresultStatus.argtypes=(c.c_void_p,)
p.PQresultStatus.restype=c.c_int
p.PQgetvalue.argtypes=(c.c_void_p,c.c_int,c.c_int)
p.PQgetvalue.restype=c.c_char_p
p.PQclear.argtypes=(c.c_void_p,)
p.PQfinish.argtypes=(c.c_void_p,)
params={"host":"127.0.0.1","port":i["port"],"dbname":"postgres","user":i["username"],"password":i["password"],"connect_timeout":"2","sslmode":"disable","gssencmode":"disable"}
arr=c.c_char_p*(len(params)+1)
conn=p.PQconnectdbParams(arr(*[k.encode() for k in params]),arr(*[v.encode() for v in params.values()]),0)
if not conn: sys.exit(3)
try:
    if p.PQstatus(conn)!=0: sys.exit(4)
    r=p.PQexec(conn,b"SELECT current_user")
    if not r: sys.exit(3)
    try:
        if p.PQresultStatus(r)!=2 or p.PQgetvalue(r,0,0)!=i["username"].encode(): sys.exit(3)
    finally: p.PQclear(r)
finally: p.PQfinish(conn)
`

func exerciseActualOpenBaoPostgres(t *testing.T, f *openBaoSSHFixture, db *sql.DB, dir, deviceID string, env []string, run func(...string) string) {
	t.Helper()
	bin := os.Getenv("HUFU_POSTGRES_E2E_BIN")
	if bin == "" {
		return
	}
	if !filepath.IsAbs(bin) || f == nil {
		t.Fatal("HUFU_POSTGRES_E2E_BIN requires absolute bin directory and HUFU_OPENBAO_E2E_BIN")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("PostgreSQL integration requires Python 3 and libpq.so.5")
	}
	pg := t.TempDir()
	salt := make([]byte, 24)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	adminPassword := hex.EncodeToString(salt)
	pw := filepath.Join(pg, "pw")
	if err := os.WriteFile(pw, []byte(adminPassword+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pgEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + pg, "LANG=C"}
	data := filepath.Join(pg, "data")
	initCtx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	init := exec.CommandContext(initCtx, filepath.Join(bin, "initdb"), "-D", data, "-L", filepath.Join(bin, "..", "share", "postgresql"), "--locale=C", "--encoding=UTF8", "--auth=scram-sha-256", "--username=hufupgadmin", "--pwfile="+pw)
	init.Env = pgEnv
	if out, err := init.CombinedOutput(); err != nil {
		t.Fatalf("PostgreSQL fixture initialized unsuccessfully: %v (%s)", err, strings.ReplaceAll(string(out), adminPassword, "[redacted]"))
	}
	if err := os.Remove(pw); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	pgCmd := exec.Command(filepath.Join(bin, "postgres"), "-D", data, "-h", "127.0.0.1", "-p", port, "-k", "")
	pgCmd.Env, pgCmd.Stdout, pgCmd.Stderr = pgEnv, io.Discard, io.Discard
	if err := pgCmd.Start(); err != nil {
		t.Fatal("start local PostgreSQL:", err)
	}
	done := make(chan error, 1)
	go func() { done <- pgCmd.Wait() }()
	t.Cleanup(func() {
		_ = pgCmd.Process.Signal(syscall.SIGINT)
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			_ = pgCmd.Process.Kill()
			<-done
		}
	})
	probe := func(username, password string) int {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, py, "-I", "-c", postgresLibPQProbe)
		cmd.Env = pgEnv
		raw, _ := json.Marshal(map[string]string{"port": port, "username": username, "password": password})
		defer clear(raw)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(raw), io.Discard, io.Discard
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return exit.ExitCode()
			}
			return -1
		}
		return 0
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		code := probe("hufupgadmin", adminPassword)
		if code == 0 {
			break
		}
		if code != 4 || time.Now().After(deadline) {
			t.Fatalf("local PostgreSQL readiness failed (libpq probe code %d)", code)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, step := range []struct {
		api  string
		body map[string]any
	}{
		{"/v1/sys/mounts/database", map[string]any{"type": "database"}},
		{"/v1/database/config/hufu-fixture", map[string]any{"plugin_name": "postgresql-database-plugin", "allowed_roles": []string{"fixture"}, "connection_url": "postgresql://{{username}}:{{password}}@127.0.0.1:" + port + "/postgres?sslmode=disable", "username": "hufupgadmin", "password": adminPassword, "password_authentication": "scram-sha-256"}},
		{"/v1/database/roles/fixture", map[string]any{"db_name": "hufu-fixture", "creation_statements": []string{`CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'`}, "revocation_statements": []string{`DROP ROLE IF EXISTS "{{name}}"`}, "default_ttl": "2m", "max_ttl": "2m"}},
		{"/v1/sys/policies/acl/hufu-fixture-db", map[string]any{"policy": "path \"database/creds/fixture\" { capabilities = [\"read\"] }\npath \"sys/leases/revoke\" { capabilities = [\"update\"] }"}},
	} {
		if code, _ := f.request(t.Context(), "POST", step.api, step.body, f.root); code != 200 && code != 204 {
			t.Fatalf("OpenBao PostgreSQL setup %s returned %d", step.api, code)
		}
	}
	type tokenReceipt struct {
		Auth struct {
			Token string `json:"client_token"`
		}
	}
	code, raw := f.request(t.Context(), "POST", "/v1/auth/token/create", map[string]any{"policies": []string{"hufu-fixture-db"}, "ttl": "10m", "no_default_policy": true}, f.root)
	var ar tokenReceipt
	if code != 200 || json.Unmarshal(raw, &ar) != nil || ar.Auth.Token == "" {
		t.Fatal("OpenBao PostgreSQL scoped token creation failed")
	}
	defer clear(raw)
	const provider = "actual-openbao-postgres"
	if _, err := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES(?,?,'vaultdyn',?,'{"mount":"database","role":"fixture","engine":"database"}',0,0)`, provider, provider, f.url); err != nil {
		t.Fatal(err)
	}
	seedProviderCredential(t, db, provider, ar.Auth.Token, env)
	if _, err := db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('actual-openbao-postgres-policy',?,?,'fixture','["vault:lease_issue","vault:lease_revoke"]','vault_lease',0,0)`, deviceID, provider); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "openbao-postgres-credential.json")
	log := run("lease", "issue", "--provider", provider, "--out", out, "--json")
	var credential struct {
		ID                 string `json:"credential_id"`
		Username, Password string
	}
	rawCred, err := os.ReadFile(out)
	defer clear(rawCred)
	if err != nil || json.Unmarshal(rawCred, &credential) != nil || credential.ID == "" || credential.Username == "" || credential.Username == "hufupgadmin" || credential.Password == "" || strings.Contains(log, credential.Password) || strings.Contains(string(rawCred), ar.Auth.Token) {
		t.Fatal("invalid PostgreSQL credential receipt")
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("PostgreSQL credential file is not owner-only")
	}
	if probe(credential.Username, credential.Password) != 0 {
		t.Fatal("issued credential did not authenticate and execute SQL")
	}
	if strings.TrimSpace(run("lease", "revoke", "--provider", provider, "--credential", credential.ID)) != "revoked" {
		t.Fatal("OpenBao PostgreSQL revocation was not confirmed")
	}
	if probe(credential.Username, credential.Password) != 4 || probe("hufupgadmin", adminPassword) != 0 {
		t.Fatal("revoked credential still usable, or PostgreSQL stopped accepting connections")
	}
	t.Log("REAL POSTGRES E2E PASS: native Hufu lease created a user in PostgreSQL through OpenBao, SELECT current_user succeeded, and revoke blocked subsequent logins while the database remained healthy")
}
