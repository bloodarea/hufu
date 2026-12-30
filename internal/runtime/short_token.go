// Short-token dispatch adapts the real Git helper RPC to audited encrypted issuance.
// Client routing is never a provider URL or numeric repository grant; never log RPC payloads.
package runtime

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/credentials"
	"github.com/bloodarea/hufu/internal/githelper"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/provider/githubapp"
	"github.com/bloodarea/hufu/internal/resource"
)

// githubapp uses precisely the same Git resource/action parser as PAT Git. Adapt
// authoritative provider metadata here instead of trusting any client kind hint.
type runtimeAuthzProviders struct{ *credentials.SQLStore }

func (s runtimeAuthzProviders) Provider(ctx context.Context, id string) (authz.Provider, error) {
	p, err := s.SQLStore.Provider(ctx, id)
	// Both short-token and OAuth2 providers resolve against Git's grammar, so
	// authorization sees the same resource/action space as PAT Git.
	if p.Kind == "githubapp" || p.Kind == "oauth2git" {
		p.Kind = "genericgit"
	}
	return p, err
}
func (r *Runtime) authorizeRuntime(ctx context.Context, request authz.Request) (authz.Decision, error) {
	store := credentials.NewSQLStore(r.db)
	decision := authz.NewEngine(store, store, runtimeAuthzProviders{store}, store).Evaluate(ctx, request)
	outcome := "DENY"
	if decision.Allowed {
		outcome = "ALLOW"
	} else if decision.Reason == authz.SourceError {
		outcome = "ERROR"
	}
	err := (runtimeAuthorizationAudit{r}).Record(ctx, credentials.AuditRecord{At: time.Now(), DeviceID: request.DeviceID, ProviderID: request.ProviderID, Action: request.Method, Resource: string(decision.Resource), Decision: outcome, Reason: string(decision.Reason), CorrelationID: request.CorrelationID})
	if err != nil {
		return authz.Decision{Reason: authz.SourceError}, audit.ErrPersistence
	}
	return decision, nil
}

type shortTokenRequest struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	// Existing Git helper has no operation hint and therefore defaults to pull.
	// An explicit push is independently authorized and never inferred from pull.
	Action string `json:"action,omitempty"`
}

type shortTokenResponse struct {
	Token             string    `json:"token"`
	CredentialID      string    `json:"credential_id"`
	ExpiresAt         time.Time `json:"expires_at"`
	UpstreamExpiresAt time.Time `json:"upstream_expires_at"`
}

func (shortTokenResponse) String() string     { return "runtime.shortTokenResponse[REDACTED]" }
func (s shortTokenResponse) GoString() string { return s.String() }

func (r *Runtime) issueShortToken(ctx context.Context, peer controlPeer, raw json.RawMessage) (json.RawMessage, protocol.ErrorCode) {
	var q shortTokenRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(&struct{}{}) != io.EOF || q.Protocol != "https" || len(q.Host) > 255 || len(q.Path) > 2048 || q.Host == "" || q.Path == "" || strings.ContainsAny(q.Host+q.Path, "\r\n\x00\\") {
		return nil, protocol.ErrInvalidFrame
	}
	target, err := url.Parse("https://" + q.Host + "/" + q.Path)
	if err != nil || target.Host != q.Host || target.User != nil || target.RawQuery != "" || target.Fragment != "" || target.Hostname() == "" || strings.ContainsAny(q.Host, " /\t") {
		return nil, protocol.ErrInvalidFrame
	}
	if q.Action == "" {
		q.Action = string(resource.GitPull)
	}
	if q.Action != string(resource.GitPull) && q.Action != string(resource.GitPush) {
		return nil, protocol.ErrPermissionDenied
	}
	// Resolve routing only against server-registered clone origins. Ambiguity is
	// denied, never resolved by database iteration order or by a client provider ID.
	rows, err := r.db.QueryContext(ctx, `SELECT id,kind,base_url FROM providers`)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	var id, kind, relative string
	for rows.Next() {
		var candidate, k, base string
		if rows.Scan(&candidate, &k, &base) != nil {
			rows.Close()
			return nil, protocol.ErrSourceError
		}
		u, e := url.Parse(base)
		if e != nil || u.User != nil || !strings.EqualFold(u.Host, q.Host) {
			continue
		}
		prefix := strings.TrimRight(u.Path, "/") + "/"
		if !strings.HasPrefix(target.Path, prefix) {
			continue
		}
		if id != "" {
			rows.Close()
			return nil, protocol.ErrPermissionDenied
		}
		id, kind, relative = candidate, k, strings.TrimPrefix(target.EscapedPath(), prefix)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	if id == "" {
		return nil, protocol.ErrPermissionDenied
	}
	if kind != "githubapp" {
		return nil, protocol.ErrInvalidResource
	}
	service := "git-upload-pack"
	if q.Action == string(resource.GitPush) {
		service = "git-receive-pack"
	}
	request := authz.Request{DeviceID: peer.deviceID, ProviderID: id, Method: "GET", RawPath: "/" + strings.TrimSuffix(relative, "/") + "/info/refs", RawQuery: "service=" + service, CorrelationID: newCorrelationID()}
	decision, err := r.Authorize(ctx, request)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	if !decision.Allowed || string(decision.Action) != q.Action || decision.RouteMode != "short_token" || decision.MaxTTLSec <= 0 {
		return nil, protocol.ErrPermissionDenied
	}
	p, err := r.providerCredentialRow(ctx, id)
	if err != nil || p.kind != "githubapp" || p.status != "active" {
		return nil, protocol.ErrSourceError
	}
	plain, err := r.decryptProvider(ctx, id, p)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	defer clear(plain)
	var key struct {
		AppID         string `json:"app_id"`
		PrivateKeyPEM string `json:"private_key_pem"`
	}
	if json.Unmarshal(plain, &key) != nil {
		return nil, protocol.ErrSourceError
	}
	if key.AppID == "" {
		key.AppID = p.config.AppID
	}
	pem := []byte(key.PrivateKeyPEM)
	defer clear(pem)
	api, err := githubapp.NewClient(p.config.APIBaseURL, nil)
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	contents := githubapp.ContentsRead
	if decision.Action == resource.GitPush {
		contents = githubapp.ContentsWrite
	}
	// Bound before duration conversion to avoid int64 overflow from policy data.
	maxTTL := time.Duration(min(decision.MaxTTLSec, int64(githubapp.MaxTokenTTL/time.Second))) * time.Second
	grant := githelper.Grant{ProviderID: id, Resource: string(decision.Resource), InstallationID: p.config.InstallationID, RepositoryID: p.config.Repositories[string(decision.Resource)], Contents: contents, TTL: maxTTL, MaxTTL: maxTTL}
	if grant.InstallationID <= 0 || grant.RepositoryID <= 0 {
		return nil, protocol.ErrSourceError
	}
	store := runtimeTokenStore{SQLStore: githelper.NewSQLStore(r.db), runtime: r, request: request}
	issuer, err := githelper.NewIssuer(githelper.IssuerOptions{Store: store, Keys: r.keys, KEKVersion: r.cfg.KEKVersion, Providers: fixedTokenProvider{githelper.Provider{API: api, AppID: key.AppID, PrivateKeyPEM: pem}}, Authorizer: fixedTokenGrant{grant}})
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	flow, cleanup, err := r.RegisterManagedFlow(ctx, peer.deviceID)
	if err != nil {
		return nil, protocol.ErrPermissionDenied
	}
	defer cleanup()
	token, err := issuer.Issue(flow, peer.deviceID, githelper.Query{Protocol: q.Protocol, Host: q.Host, Path: q.Path})
	if err != nil {
		if errors.Is(err, githelper.ErrDenied) {
			return nil, protocol.ErrPermissionDenied
		}
		return nil, protocol.ErrSourceError
	}
	payload, err := json.Marshal(shortTokenResponse{Token: token.Token, CredentialID: token.CredentialID, ExpiresAt: token.LocalEnforcementWindow, UpstreamExpiresAt: token.UpstreamExpiresAt})
	if err != nil {
		return nil, protocol.ErrSourceError
	}
	return payload, ""
}

type fixedTokenProvider struct{ provider githelper.Provider }

func (p fixedTokenProvider) Provider(context.Context, string) (githelper.Provider, error) {
	return p.provider, nil
}

type fixedTokenGrant struct{ grant githelper.Grant }

func (g fixedTokenGrant) AuthorizeShortToken(context.Context, string, githelper.Query) (githelper.Grant, error) {
	return g.grant, nil
}

// Embed the lifecycle store unchanged, replacing just issuance persistence with
// an audit transaction. Returned credential_id is this committed record's ID.
type runtimeTokenStore struct {
	*githelper.SQLStore
	runtime *Runtime
	request authz.Request
}

func (s runtimeTokenStore) Insert(ctx context.Context, c githelper.Record) error {
	event := audit.Event{ActorType: "device", DeviceID: c.DeviceID, ProviderID: c.ProviderID, Action: "credential.issued", Resource: c.Resource, RouteMode: "short_token", Decision: "ALLOW", CorrelationID: c.ID}
	if c.Status == "revoke_pending" {
		event.Action = "credential.cleanup_pending"
		event.Decision = "ERROR"
	}
	_, err := s.runtime.writer.Transact(ctx, s.runtime.db, event, func(tx *sql.Tx) error {
		// Re-evaluate the policy and all mutable authorities inside the write
		// transaction: a device/policy revoke during the upstream mint cannot escape.
		if c.Status == "active" {
			source := tokenTxSource{tx}
			decision := authz.NewEngine(source, source, source, source).Evaluate(ctx, s.request)
			if !decision.Allowed || decision.RouteMode != "short_token" {
				return githelper.ErrDenied
			}
			if c.Deadline.After(c.IssuedAt.Add(time.Duration(min(decision.MaxTTLSec, int64(githubapp.MaxTokenTTL/time.Second))) * time.Second)) {
				return githelper.ErrDenied
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO active_credentials(id,credential_type,device_id,provider_id,resource,revoke_supported,dek_wrapped,dek_wrapped_nonce,handle_ciphertext,handle_nonce,crypto_version,kek_version,status,issued_at,expires_at,next_retry_at) VALUES(?,'short_token',?,?,?,1,?,?,?,?,?,?,?,?,?,?)`, c.ID, c.DeviceID, c.ProviderID, c.Resource, c.Envelope.WrappedDEK, c.Envelope.WrappedDEKNonce, c.Envelope.Ciphertext, c.Envelope.Nonce, c.Envelope.CryptoVersion, c.Envelope.KEKVersion, c.Status, c.IssuedAt.Unix(), c.Deadline.Unix(), c.NextRetryAt.Unix())
		return err
	})
	if err != nil {
		return githelper.ErrStore
	}
	return nil
}

// Transaction-scoped authorization sources close issuance/revocation races.
type tokenTxSource struct{ tx *sql.Tx }

func (s tokenTxSource) KillSwitch(ctx context.Context) (bool, error) {
	var v string
	err := s.tx.QueryRowContext(ctx, `SELECT value FROM meta_config WHERE key='global_kill_switch'`).Scan(&v)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	parsed, parseErr := strconv.ParseBool(strings.TrimSpace(v))
	if parseErr != nil {
		return false, errors.New("runtime: invalid global kill switch")
	}
	return parsed, nil
}
func (s tokenTxSource) Device(ctx context.Context, id string) (authz.Device, error) {
	var d authz.Device
	err := s.tx.QueryRowContext(ctx, `SELECT id,status,expires_at FROM devices WHERE id=?`, id).Scan(&d.ID, &d.Status, &d.ExpiresAt)
	return d, err
}
func (s tokenTxSource) Provider(ctx context.Context, id string) (authz.Provider, error) {
	var p authz.Provider
	var driver sql.NullString
	err := s.tx.QueryRowContext(ctx, `SELECT id,kind,status,json_extract(config_json,'$.driver') FROM providers WHERE id=?`, id).
		Scan(&p.ID, &p.Kind, &p.Status, &driver)
	p.Driver = driver.String
	if p.Kind == "githubapp" {
		p.Kind = "genericgit"
	}
	return p, err
}
func (s tokenTxSource) Policies(ctx context.Context, device, provider string) ([]authz.Policy, error) {
	rows, err := s.tx.QueryContext(ctx, `SELECT id,device_id,provider_id,resource_pattern,actions_json,route_mode,max_ttl_sec,enabled FROM policies WHERE device_id=? AND provider_id=?`, device, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []authz.Policy
	for rows.Next() {
		var p authz.Policy
		if rows.Scan(&p.ID, &p.DeviceID, &p.ProviderID, &p.ResourcePattern, &p.ActionsJSON, &p.RouteMode, &p.MaxTTLSec, &p.Enabled) != nil {
			return nil, githelper.ErrStore
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Worker provider access deliberately permits inactive providers: disabling one
// must not prevent revoking an already issued installation token.
type runtimeTokenProviders struct{ runtime *Runtime }

func (s runtimeTokenProviders) Provider(ctx context.Context, id string) (githelper.Provider, error) {
	p, err := s.runtime.providerCredentialRow(ctx, id)
	if err != nil || p.kind != "githubapp" {
		return githelper.Provider{}, githelper.ErrUnavailable
	}
	api, err := githubapp.NewClient(p.config.APIBaseURL, nil)
	if err != nil {
		return githelper.Provider{}, githelper.ErrUnavailable
	}
	return githelper.Provider{API: api}, nil
}
