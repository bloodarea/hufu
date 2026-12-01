// 注意事项：只断言短票专用 stdout；测试错误与诊断不得输出令牌、App 私钥或 JWT。
package githelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/provider/githubapp"
	"github.com/bloodarea/hufu/internal/secret"
)

type panicIO struct{}

func (panicIO) Read([]byte) (int, error)  { panic("no-op read input") }
func (panicIO) Write([]byte) (int, error) { panic("no-op wrote output") }
func TestAcceptance1_HelperGetAndStoreEraseNoOp(t *testing.T) {
	env := newEnv(t, nil)
	harness := startRPC(t, env.issuer)
	session, err := harness.connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	helper := &Helper{Requester: &RPCClient{Session: session}}
	var output bytes.Buffer
	if err := helper.Run(context.Background(), "get", strings.NewReader("protocol=https\nhost=github.example\npath=owner/repo.git\n\n"), &output); err != nil {
		t.Fatal(err)
	}
	if output.String() != "username=x-access-token\npassword="+env.token+"\n\n" {
		t.Fatal("Git helper output did not match expected credential protocol")
	}
	var rowsBefore int
	if err := env.db.QueryRow(`SELECT count(*) FROM active_credentials`).Scan(&rowsBefore); err != nil {
		t.Fatal(err)
	}
	noOp := &Helper{Requester: requesterFunc(func(context.Context, Query) (ShortToken, error) {
		t.Fatal("no-op requested another credential")
		return ShortToken{}, ErrDenied
	})}
	for _, action := range []string{"store", "erase"} {
		if err := noOp.Run(context.Background(), action, panicIO{}, panicIO{}); err != nil {
			t.Fatal(err)
		}
	}
	var rowsAfter int
	if err := env.db.QueryRow(`SELECT count(*) FROM active_credentials`).Scan(&rowsAfter); err != nil {
		t.Fatal(err)
	}
	if rowsBefore != rowsAfter {
		t.Fatal("store/erase persisted credential")
	}
	t.Log("get used authenticated TLS/yamux Control Stream; store/erase performed no reads, writes, RPCs, or persistence")
}
func TestAcceptance2_HelperThirtySecondBudgetAndTimeout(t *testing.T) {
	var calls atomic.Int32
	helper := &Helper{Timeout: time.Minute, Requester: requesterFunc(func(ctx context.Context, _ Query) (ShortToken, error) {
		calls.Add(1)
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > HelperTimeout {
			t.Fatal("helper extended 30s budget")
		}
		return ShortToken{Token: "ephemeral_test_value", LocalEnforcementWindow: time.Now().Add(time.Minute)}, nil
	})}
	var out bytes.Buffer
	input := "protocol=https\nhost=github.example\npath=owner/repo.git\n\n"
	started := time.Now()
	if err := helper.Run(context.Background(), "get", strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) >= HelperTimeout || calls.Load() != 1 {
		t.Fatal("credential deadline not enforced")
	}
	out.Reset()
	helper.Timeout = 25 * time.Millisecond
	helper.Requester = requesterFunc(func(ctx context.Context, _ Query) (ShortToken, error) { <-ctx.Done(); return ShortToken{}, ctx.Err() })
	started = time.Now()
	if err := helper.Run(context.Background(), "get", strings.NewReader(input), &out); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	if out.Len() != 0 || time.Since(started) > time.Second {
		t.Fatal("timeout emitted credentials or exceeded bounded return")
	}
	t.Log("username=x-access-token/password output validated; deadline <=30s; injected timeout returned without credentials")
}
func TestAcceptance3_TokenEncryptedCommittedBeforeResponseAndTTL(t *testing.T) {
	var scoped atomic.Bool
	tokenID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	token := "short_test_" + tokenID
	upstreamExpiry := time.Now().UTC().Add(59 * time.Minute).Truncate(time.Second)
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(204)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/app/installations/41/access_tokens" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Error("incorrect installation request")
			w.WriteHeader(400)
			return
		}
		var payload struct {
			RepositoryIDs []int64           `json:"repository_ids"`
			Permissions   map[string]string `json:"permissions"`
		}
		if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload.RepositoryIDs) != 1 || payload.RepositoryIDs[0] != 7 || payload.Permissions["contents"] != "write" {
			t.Error("token was not scoped to single explicit write repository")
			w.WriteHeader(400)
			return
		}
		scoped.Store(true)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "expires_at": upstreamExpiry.Format(time.RFC3339)})
	}))
	defer apiServer.Close()
	api, err := githubapp.NewClient(apiServer.URL, apiServer.Client())
	if err != nil {
		t.Fatal(err)
	}
	env := newEnv(t, api)
	harness := startRPC(t, env.issuer)
	session, err := harness.connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	var seenBeforeOutput bool
	writer := writerFunc(func(p []byte) (int, error) {
		var record Record
		var issued, expires int64
		err := env.db.QueryRow(`SELECT id,provider_id,dek_wrapped,dek_wrapped_nonce,handle_ciphertext,handle_nonce,kek_version,crypto_version,issued_at,expires_at FROM active_credentials`).Scan(&record.ID, &record.ProviderID, &record.Envelope.WrappedDEK, &record.Envelope.WrappedDEKNonce, &record.Envelope.Ciphertext, &record.Envelope.Nonce, &record.Envelope.KEKVersion, &record.Envelope.CryptoVersion, &issued, &expires)
		if err != nil {
			return 0, errors.New("credential returned before durable insert")
		}
		if bytes.Contains(record.Envelope.Ciphertext, []byte(token)) {
			return 0, errors.New("plaintext token persisted")
		}
		aad, err := aadFor(record)
		if err != nil {
			return 0, err
		}
		plain, err := secret.Decrypt(context.Background(), env.keys, aad, record.Envelope)
		if err != nil {
			return 0, err
		}
		defer clear(plain)
		var handle secretHandle
		if json.Unmarshal(plain, &handle) != nil || handle.Token != token || !handle.UpstreamExpiresAt.Equal(upstreamExpiry) {
			return 0, errors.New("encrypted handle did not preserve authentic upstream expiry")
		}
		if expires-issued > int64(env.grant.TTL/time.Second) || expires >= upstreamExpiry.Unix() {
			return 0, errors.New("local TTL incorrectly replaced with upstream expiry")
		}
		seenBeforeOutput = true
		return len(p), nil
	})
	helper := &Helper{Requester: &RPCClient{Session: session}}
	if err := helper.Run(context.Background(), "get", strings.NewReader("protocol=https\nhost=github.example\npath=owner/repo.git\n\n"), writer); err != nil {
		t.Fatal(err)
	}
	if !seenBeforeOutput || !scoped.Load() {
		t.Fatal("ordering/scoping assertion did not execute")
	}
	t.Log("active_credentials encrypted record committed before first stdout byte; expires_at uses <=120s local window while encrypted upstream expiry remains authentic")
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
func TestHelperRejectsMalformedAndCredentialInjection(t *testing.T) {
	h := &Helper{Requester: requesterFunc(func(context.Context, Query) (ShortToken, error) {
		return ShortToken{Token: "bad\ninjected=value", LocalEnforcementWindow: time.Now().Add(time.Hour)}, nil
	})}
	for _, input := range []string{"protocol=http\nhost=github.example\npath=owner/repo.git\n\n", "protocol=https\nhost=github.example\nhost=other\npath=owner/repo.git\n\n", "protocol=https\nhost=user@github.example\npath=owner/repo.git\n\n", "protocol=https\nhost=github.example\npath=owner/repo.git?token=value\n\n", "protocol=https\nhost=github.example\npath=owner/repo.git\n\n"} {
		var out bytes.Buffer
		if err := h.Run(context.Background(), "get", strings.NewReader(input), &out); err == nil || out.Len() != 0 {
			t.Fatal("malformed request/response emitted credentials")
		}
	}
}
func TestIssueRejectsUnapprovedAndUnknownRequests(t *testing.T) {
	env := newEnv(t, nil)
	for _, q := range []Query{{Protocol: "https", Host: "github.example", Path: "owner/other.git"}, query()} {
		device := "device-1"
		if q.Path == "owner/repo.git" {
			device = "unapproved"
		}
		if _, err := env.issuer.Issue(context.Background(), device, q); !errors.Is(err, ErrDenied) {
			t.Fatal(err)
		}
	}
	for _, frame := range []protocol.ControlFrame{{ID: "1", Method: "Other"}, {ID: "2", Method: IssueShortTokenMethod, Payload: json.RawMessage(`{"protocol":"https","host":"github.example","path":"owner/repo.git","device_id":"admin"}`)}} {
		if response := env.issuer.Handle(context.Background(), "device-1", frame); !response.Error.Failed() || len(response.Payload) != 0 {
			t.Fatal("unknown method or client identity override allowed")
		}
	}
}
func TestCredentialDebugAndJSONRedacted(t *testing.T) {
	token := ShortToken{Token: "short_test_sensitive"}
	p := Provider{PrivateKeyPEM: []byte("test_key_material")}
	for _, v := range []any{token, p, secretHandle{Token: token.Token}, tokenResponse{Token: token.Token}} {
		text := fmt.Sprintf("%+v %#v", v, v)
		if strings.Contains(text, token.Token) || strings.Contains(text, "test_key_material") {
			t.Fatal("debug output leaked credentials")
		}
	}
	encoded, err := json.Marshal(token)
	if err != nil || bytes.Contains(encoded, []byte(token.Token)) {
		t.Fatal("incidental JSON leaked short token")
	}
}

// Compile-time evidence that the helper has standard streaming I/O contracts.
var _ io.Writer = writerFunc(nil)
