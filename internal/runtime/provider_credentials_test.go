// Credential integration tests use generated synthetic secrets and real SQLite/TLS streams.
// Failure messages report predicates only: never render credentials, frames or upstream request headers.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/githelper"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/tunnel"
)

func credentialTestValue(t *testing.T) string {
	t.Helper()
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}
func setProviderTestCredential(t *testing.T, r *Runtime, id, plain string) {
	t.Helper()
	e, err := r.encryptProvider(httptest.NewRequest("PUT", "/", nil), id, plain)
	if err != nil {
		t.Fatal("encrypt synthetic credential")
	}
	_, err = r.db.Exec(`UPDATE providers SET secrets_ciphertext=?,secrets_nonce=?,dek_wrapped=?,dek_wrapped_nonce=?,kek_version=?,crypto_version=?,updated_at=updated_at+1 WHERE id=?`, e.Ciphertext, e.Nonce, e.WrappedDEK, e.WrappedDEKNonce, e.KEKVersion, e.CryptoVersion, id)
	if err != nil {
		t.Fatal(err)
	}
}
func credentialTestDevice(t *testing.T, r *Runtime) *identity.Device {
	t.Helper()
	d := verificationDevice(t)
	fp, _ := d.Fingerprint()
	if _, err := r.db.Exec(`INSERT INTO devices(id,name,pubkey_ed25519,fingerprint,created_at) VALUES('credential-device','test',?,?,0)`, d.Public(), fp); err != nil {
		t.Fatal(err)
	}
	return d
}
func credentialTestProvider(t *testing.T, r *Runtime, id, kind, base, config string) {
	t.Helper()
	if _, err := r.db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES(?,?,?,?,?,0,0)`, id, id, kind, base, config); err != nil {
		t.Fatal(err)
	}
}
func credentialTestPolicy(t *testing.T, r *Runtime, provider, resource, actions, route string) {
	t.Helper()
	if _, err := r.db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,created_at,updated_at) VALUES(?, 'credential-device',?,?,?,?,90,0,0)`, provider+"-policy", provider, resource, actions, route); err != nil {
		t.Fatal(err)
	}
}
func credentialProxyRequest(t *testing.T, s *tunnel.Session, provider, path, method string, headers map[string][]string) protocol.ProxyResponse {
	t.Helper()
	stream, err := s.OpenProxy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	if headers == nil {
		headers = map[string][]string{}
	}
	headers["Content-Length"] = []string{"0"}
	if protocol.WriteProxyRequest(stream, protocol.ProxyRequest{ProviderID: provider, NormalizedPath: path, Method: method, Headers: headers}) != nil {
		t.Fatal("write proxy frame")
	}
	response, err := protocol.ReadProxyResponse(stream)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode == 200 {
		if _, err := io.Copy(io.Discard, newChunkedBody(stream)); err != nil {
			t.Fatal(err)
		}
	}
	return response
}

func TestProxyCredentialsInjectionAndFailClosed(t *testing.T) {
	for _, kind := range []string{"registry", "genericgit"} {
		t.Run(kind, func(t *testing.T) {
			r := verificationRuntime(t, true)
			d := credentialTestDevice(t, r)
			token := credentialTestValue(t)
			var hits atomic.Int64
			var bad atomic.Bool
			want := "Bearer " + token
			path, pattern, actions := "/@test/pkg", "@test/pkg", `["npm:install"]`
			if kind == "genericgit" {
				want = "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
				path = "/owner/repo.git/info/refs?service=git-upload-pack"
				pattern = "owner/repo"
				actions = `["git:pull"]`
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				hits.Add(1)
				if req.Header.Get("Authorization") != want || req.Header.Get("Cookie") != "" || req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("X-Api-Key") != "" {
					bad.Store(true)
				}
				w.WriteHeader(200)
			}))
			defer upstream.Close()
			credentialTestProvider(t, r, "upstream", kind, upstream.URL, `{"allow_private_network":true}`)
			credentialTestPolicy(t, r, "upstream", pattern, actions, "proxy")
			s, err := tunnelTestSession(t, r, d)
			if err != nil {
				t.Fatal(err)
			}
			// A credential-less active provider must fail locally, before opening a socket.
			response := credentialProxyRequest(t, s, "upstream", path, "GET", nil)
			if response.Error != protocol.ErrSourceError || hits.Load() != 0 {
				t.Fatal("missing credentials did not fail closed")
			}
			setProviderTestCredential(t, r, "upstream", token)
			clientHeaders := map[string][]string{"authorization": {"Bearer client-must-not-forward"}, "AUTHORIZATION": {"Basic second-client-value"}, "cookie": {"client=yes"}, "proxy-authorization": {"Basic discarded"}, "x-api-key": {"discarded"}, "Connection": {"Authorization, X-Api-Key"}}
			response = credentialProxyRequest(t, s, "upstream", path, "GET", clientHeaders)
			if response.StatusCode != 200 || hits.Load() != 1 || bad.Load() {
				t.Fatal("server credential injection/client auth stripping failed")
			}
			if clientHeaders["authorization"][0] != "Bearer client-must-not-forward" {
				t.Fatal("client header map was mutated")
			}
			// Rotation is observed on the immediately following request, without cache TTL.
			token = credentialTestValue(t)
			want = "Bearer " + token
			if kind == "genericgit" {
				want = "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
			}
			setProviderTestCredential(t, r, "upstream", token)
			response = credentialProxyRequest(t, s, "upstream", path, "GET", nil)
			if response.StatusCode != 200 || hits.Load() != 2 || bad.Load() {
				t.Fatal("rotation did not take effect immediately")
			}
			// Tamper the authenticated ciphertext; a prior successful decrypt grants nothing.
			if _, err := r.db.Exec(`UPDATE providers SET secrets_ciphertext=randomblob(length(secrets_ciphertext)) WHERE id='upstream'`); err != nil {
				t.Fatal(err)
			}
			response = credentialProxyRequest(t, s, "upstream", path, "GET", nil)
			if response.Error != protocol.ErrSourceError || hits.Load() != 2 {
				t.Fatal("decrypt failure contacted upstream")
			}
			response = credentialProxyRequest(t, s, "upstream", path, "PUT", nil)
			if response.StatusCode != 403 || hits.Load() != 2 {
				t.Fatal("unauthorized request contacted upstream")
			}
			assertCredentialAuditSafe(t, r, token)
			t.Log("success injected server Authorization; client authentication stripped; missing/tampered credentials and DENY upstream delta=0; rotation immediate")
		})
	}
}
func TestProxyStructuredCredentialAndHeaderSafety(t *testing.T) {
	r := verificationRuntime(t, false)
	token := credentialTestValue(t)
	credentialTestProvider(t, r, "git", "genericgit", "https://git.invalid", `{}`)
	plain, _ := json.Marshal(map[string]string{"username": "service-user", "pat": token})
	setProviderTestCredential(t, r, "git", string(plain))
	_, authorization, err := r.providerProxyConfig(t.Context(), "git")
	if err != nil || authorization != "Basic "+base64.StdEncoding.EncodeToString([]byte("service-user:"+token)) {
		t.Fatal("configured Git username was not applied")
	}
	setProviderTestCredential(t, r, "git", "bad\r\nInjected: value")
	if _, _, err := r.providerProxyConfig(t.Context(), "git"); err == nil || strings.Contains(err.Error(), "Injected") {
		t.Fatal("invalid credential unsafe error")
	}
}
func assertCredentialAuditSafe(t *testing.T, r *Runtime, values ...string) {
	t.Helper()
	rows, err := r.db.Query(`SELECT action,resource,reason,correlation_id FROM audit_logs`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, c, d string
		if rows.Scan(&a, &b, &c, &d) != nil {
			t.Fatal("audit read")
		}
		for _, v := range values {
			if v != "" && strings.Contains(a+b+c+d, v) {
				t.Fatal("credential leaked in audit")
			}
		}
	}
	if rows.Err() != nil {
		t.Fatal("audit scan")
	}
}

type credentialAuditFailure struct{}

func (credentialAuditFailure) Insert(ctx context.Context, tx *sql.Tx, e audit.Event) (audit.Event, error) {
	if e.Action == "credential.issued" {
		return audit.Event{}, errors.New("synthetic audit failure")
	}
	return (audit.SQLiteSink{}).Insert(ctx, tx, e)
}

type shortTokenFixture struct {
	r              *Runtime
	token, private string
	host           string
	hits, revokes  atomic.Int64
	bad            atomic.Bool
	contents       string
	hook           func()
}

func newShortTokenFixture(t *testing.T) *shortTokenFixture {
	t.Helper()
	f := &shortTokenFixture{r: verificationRuntime(t, false), token: credentialTestValue(t), contents: "read"}
	credentialTestDevice(t, f.r)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.private = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == "DELETE" && req.URL.Path == "/installation/token" {
			f.revokes.Add(1)
			w.WriteHeader(204)
			return
		}
		f.hits.Add(1)
		var wire struct {
			RepositoryIDs []int64 `json:"repository_ids"`
			Permissions   struct {
				Contents string `json:"contents"`
			} `json:"permissions"`
		}
		if req.Method != "POST" || req.URL.Path != "/app/installations/23/access_tokens" || !strings.HasPrefix(req.Header.Get("Authorization"), "Bearer ") || json.NewDecoder(req.Body).Decode(&wire) != nil || len(wire.RepositoryIDs) != 1 || wire.RepositoryIDs[0] != 42 || wire.Permissions.Contents != f.contents {
			f.bad.Store(true)
		}
		if f.hook != nil {
			f.hook()
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": f.token, "expires_at": time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339)})
	}))
	t.Cleanup(api.Close)
	f.host = "git.example.invalid"
	config, _ := json.Marshal(providerRuntimeConfig{AppID: "7", InstallationID: 23, Repositories: map[string]int64{"owner/repo": 42}, APIBaseURL: api.URL})
	credentialTestProvider(t, f.r, "app", "githubapp", "https://"+f.host, string(config))
	credentialTestPolicy(t, f.r, "app", "owner/repo", `["git:pull"]`, "short_token")
	plain, _ := json.Marshal(map[string]string{"private_key_pem": f.private})
	setProviderTestCredential(t, f.r, "app", string(plain))
	return f
}
func (f *shortTokenFixture) call(t *testing.T, action string) protocol.ControlFrame {
	t.Helper()
	raw, _ := json.Marshal(shortTokenRequest{Protocol: "https", Host: f.host, Path: "owner/repo.git", Action: action})
	return f.r.dispatchControl(t.Context(), controlPeer{deviceID: "credential-device"}, protocol.ControlFrame{ID: "short-token-test", Method: "IssueShortToken", Payload: raw})
}
func TestIssueShortTokenPersistsCiphertextBeforeReturning(t *testing.T) {
	for _, action := range []string{"git:pull", "git:push"} {
		t.Run(action, func(t *testing.T) {
			f := newShortTokenFixture(t)
			if action == "git:push" {
				f.contents = "write"
				if _, err := f.r.db.Exec(`UPDATE policies SET actions_json='["git:push"]'`); err != nil {
					t.Fatal(err)
				}
			}
			started := time.Now()
			response := f.call(t, action)
			if response.Error.Failed() {
				t.Fatalf("short token failed with %s", response.Error)
			}
			var wire shortTokenResponse
			if json.Unmarshal(response.Payload, &wire) != nil || wire.Token != f.token || wire.CredentialID == "" || !wire.ExpiresAt.After(started) || wire.ExpiresAt.After(time.Now().Add(90*time.Second)) || !wire.UpstreamExpiresAt.After(wire.ExpiresAt) {
				t.Fatal("invalid short token RPC response")
			}
			var cipher, nonce, wrapped, wrapNonce []byte
			var expiry int64
			var crypto uint32
			var version uint32
			if err := f.r.db.QueryRow(`SELECT handle_ciphertext,handle_nonce,dek_wrapped,dek_wrapped_nonce,expires_at,kek_version,crypto_version FROM active_credentials WHERE id=?`, wire.CredentialID).Scan(&cipher, &nonce, &wrapped, &wrapNonce, &expiry, &version, &crypto); err != nil || len(cipher) == 0 || bytes.Contains(cipher, []byte(f.token)) || expiry != wire.ExpiresAt.Unix() {
				t.Fatal("returned credential_id has no committed ciphertext with matching expiry")
			}
			aad, _ := secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(wire.CredentialID), "app", "revoke_handle", version)
			plain, err := secret.Decrypt(t.Context(), f.r.keys, aad, secret.Envelope{Ciphertext: cipher, Nonce: nonce, WrappedDEK: wrapped, WrappedDEKNonce: wrapNonce, KEKVersion: version, CryptoVersion: crypto})
			if err != nil || !bytes.Contains(plain, []byte(f.token)) {
				t.Fatal("revocation worker cannot decrypt issued handle")
			}
			clear(plain)
			var count int
			if f.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='credential.issued' AND correlation_id=?`, wire.CredentialID).Scan(&count) != nil || count != 1 || f.hits.Load() != 1 || f.bad.Load() {
				t.Fatal("missing issuance audit or wrong upstream scope")
			}
			assertCredentialAuditSafe(t, f.r, f.token, f.private)
			t.Log("RPC credential_id points to committed nonempty authenticated ciphertext; matching issuance audit exists; one repository and action-specific contents; local TTL<=90s")
		})
	}
}
func TestIssueShortTokenFailurePaths(t *testing.T) {
	for _, mode := range []string{"unauthorized", "push-with-read", "invalid-action", "non-githubapp", "missing-secret", "decrypt-failure", "upstream-failure", "write-failure", "audit-failure", "policy-revoked-during-mint", "device-revoked-during-mint"} {
		t.Run(mode, func(t *testing.T) {
			f := newShortTokenFixture(t)
			action := ""
			want := protocol.ErrSourceError
			wantHits := int64(0)
			exec := func(query string) {
				t.Helper()
				if _, err := f.r.db.Exec(query); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "unauthorized":
				exec(`DELETE FROM policies`)
				want = protocol.ErrPermissionDenied
			case "push-with-read":
				action = "git:push"
				want = protocol.ErrPermissionDenied
			case "invalid-action":
				action = "npm:publish"
				want = protocol.ErrPermissionDenied
			case "non-githubapp":
				exec(`UPDATE providers SET kind='genericgit'`)
				want = protocol.ErrInvalidResource
			case "missing-secret":
				exec(`UPDATE providers SET secrets_ciphertext=NULL,secrets_nonce=NULL,dek_wrapped=NULL,dek_wrapped_nonce=NULL`)
			case "decrypt-failure":
				exec(`UPDATE providers SET secrets_nonce=randomblob(12)`)
			case "upstream-failure":
				f.hook = func() { exec(`SELECT 1`) }
				exec(`UPDATE providers SET config_json=json_set(config_json,'$.api_base_url','http://127.0.0.1:1')`)
			case "write-failure":
				exec(`CREATE TRIGGER deny_short_token BEFORE INSERT ON active_credentials BEGIN SELECT RAISE(ABORT,'synthetic write failure'); END`)
				wantHits = 1
			case "audit-failure":
				f.r.writer = audit.NewWriter(credentialAuditFailure{}, f.r.bus)
				wantHits = 1
			case "policy-revoked-during-mint":
				f.hook = func() { exec(`DELETE FROM policies`) }
				wantHits = 1
			case "device-revoked-during-mint":
				f.hook = func() { exec(`UPDATE devices SET status='revoked'`) }
				wantHits = 1
			}
			response := f.call(t, action)
			if response.Error != want || len(response.Payload) != 0 || f.hits.Load() != wantHits {
				t.Fatalf("failure did not fail closed: code=%s upstream_hits=%d", response.Error, f.hits.Load())
			}
			var count int
			if f.r.db.QueryRow(`SELECT count(*) FROM active_credentials`).Scan(&count) != nil || count != 0 {
				t.Fatal("failed issuance left active record")
			}
			if f.r.db.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='credential.issued'`).Scan(&count) != nil || count != 0 {
				t.Fatal("failed issuance committed audit")
			}
			if wantHits == 1 && f.revokes.Load() != 1 {
				t.Fatal("unreturned minted token was not revoked")
			}
			assertCredentialAuditSafe(t, f.r, f.token, f.private)
			t.Logf("%s: payload absent, active rows=0, issuance audits=0, upstream mint hits=%d, cleanup revokes=%d", mode, f.hits.Load(), f.revokes.Load())
		})
	}
}
func TestShortTokenDefaultWorkerRevokesEncryptedRecord(t *testing.T) {
	f := newShortTokenFixture(t)
	response := f.call(t, "")
	if response.Error.Failed() {
		t.Fatal("issuance failed")
	}
	worker, ok := f.r.cfg.CredentialWorker.(*githelper.Worker)
	if !ok {
		t.Fatal("default revocation worker not wired")
	}
	if _, err := f.r.db.Exec(`UPDATE devices SET status='revoked'`); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	var status string
	if f.r.db.QueryRow(`SELECT status FROM active_credentials`).Scan(&status) != nil || status != "revoked" || f.revokes.Load() != 1 {
		t.Fatal("runtime default worker did not revoke")
	}
	t.Log("default runtime worker decrypts same AAD and revokes after device revocation")
}

func TestOAuthRefreshPreservesAdminReplacement(t *testing.T) {
	r := verificationRuntime(t, true)
	const id = "oauth-cas"
	credentialTestProvider(t, r, id, "oauth2git", "https://git.invalid", "{}")
	setProviderTestCredential(t, r, id, credentialTestValue(t))
	stale, err := r.providerCredentialRow(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	replacement := credentialTestValue(t)
	setProviderTestCredential(t, r, id, replacement)
	if r.storeRotatedOAuthRefresh(t.Context(), id, stale, credentialTestValue(t), credentialTestValue(t)) == nil {
		t.Fatal("stale credential replaced current envelope")
	}
	row, err := r.providerCredentialRow(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := r.decryptProvider(t.Context(), id, row)
	defer clear(plain)
	if err != nil || string(plain) != replacement {
		t.Fatal("administrator credential changed")
	}
}
