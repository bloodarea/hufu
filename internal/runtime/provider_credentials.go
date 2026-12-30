// Provider credentials are decrypted only inside the server for an authorized operation.
// Never log plaintext/envelopes or forward client authentication. No decrypted credential cache is kept.
package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash/fnv"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/bloodarea/hufu/internal/provider/oauth2git"
	"github.com/bloodarea/hufu/internal/proxy"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/secret/vaultkv"
)

var errProviderCredential = errors.New("runtime: provider credentials unavailable")

// Provider config is server-controlled; repositories binds canonical owner/repo to
// its immutable numeric GitHub ID. APIBaseURL is distinct from the Git clone URL.
type providerRuntimeConfig struct {
	AllowPrivateNetwork bool             `json:"allow_private_network"`
	Username            string           `json:"username"`
	APIBaseURL          string           `json:"api_base_url"`
	AppID               string           `json:"app_id"`
	InstallationID      int64            `json:"installation_id"`
	Repositories        map[string]int64 `json:"repositories"`
	// Driver selects the registry ecosystem for kind=registry. It is server
	// metadata, never client input, and decides the path grammar and verbs.
	Driver string `json:"driver"`

	// ModelAnonymous lets the console distinguish an intentionally public source
	// from a configured token, without reading any credential.
	ModelAnonymous bool `json:"model_anonymous,omitempty"`
	OCIAnonymous   bool `json:"oci_anonymous,omitempty"`

	// TokenHosts names the additional hosts an operator has approved for this
	// registry's token service. A distribution registry may legitimately serve
	// tokens from a different host (Docker Hub uses auth.docker.io), but the
	// realm in a challenge is server-chosen input: without an explicit approval
	// the PAT would be sendable to any HTTPS host that registry names.
	TokenHosts []string `json:"token_hosts"`

	// oauth2git: the OAuth application and the platform's token endpoint.
	TokenURL string   `json:"token_url"`
	ClientID string   `json:"client_id"`
	Scopes   []string `json:"scopes"`
	// AuthScheme is Bearer (default) or Basic, matching the platform's API.
	AuthScheme string `json:"auth_scheme"`

	// vaultdyn: the dynamic engine mount, role and engine kind.
	Mount       string `json:"mount"`
	Role        string `json:"role"`
	Engine      string `json:"engine"`
	Namespace   string `json:"namespace"`
	MaxTTLSec   int64  `json:"max_ttl_sec"`
	SSHTargetIP string `json:"ssh_target_ip"`
}

type providerCredentialRow struct {
	kind, base, status string
	rawConfig          string
	config             providerRuntimeConfig
	envelope           secret.Envelope
	// backend is the credential store: "sqlite" keeps the envelope in this row,
	// "vault_kv" keeps the sealed credential in a KV v2 mount instead. The
	// relational metadata always stays in SQLite.
	vaultVersion int64
	vaultValues  map[string]string
	backend      string
	secretRef    string
}

func (r *Runtime) providerCredentialRow(ctx context.Context, id string) (providerCredentialRow, error) {
	var p providerCredentialRow
	var raw string
	var expires int64
	if r == nil || r.db == nil || r.keys == nil {
		return p, errProviderCredential
	}
	err := r.db.QueryRowContext(ctx, `SELECT kind,base_url,status,config_json,secret_backend,secret_ref,token_expires_at,secrets_ciphertext,secrets_nonce,dek_wrapped,dek_wrapped_nonce,kek_version,crypto_version FROM providers WHERE id=?`, id).Scan(&p.kind, &p.base, &p.status, &raw, &p.backend, &p.secretRef, &expires, &p.envelope.Ciphertext, &p.envelope.Nonce, &p.envelope.WrappedDEK, &p.envelope.WrappedDEKNonce, &p.envelope.KEKVersion, &p.envelope.CryptoVersion)
	if err != nil || json.Unmarshal([]byte(raw), &p.config) != nil {
		return providerCredentialRow{}, errProviderCredential
	}
	// A sqlite row must carry its envelope; a vault_kv row must name its record.
	// Anything else is a partially migrated row and is refused rather than guessed.
	p.rawConfig = raw
	switch p.backend {
	case "sqlite":
		if len(p.envelope.Ciphertext) == 0 {
			return providerCredentialRow{}, errProviderCredential
		}
	case "vault_kv":
		if p.secretRef == "" {
			return providerCredentialRow{}, errProviderCredential
		}
	default:
		return providerCredentialRow{}, errProviderCredential
	}
	return p, nil
}

func (r *Runtime) decryptProvider(ctx context.Context, id string, p providerCredentialRow) ([]byte, error) {
	if p.backend == "vault_kv" {
		return r.readVaultKVCredential(ctx, p.secretRef)
	}
	// Exact write-side AAD: admin_providers.go encryptProvider. Use the row's KEK
	// version, not the current write version, so old rows survive KEK rotation.
	aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", p.envelope.KEKVersion)
	if err != nil {
		return nil, errProviderCredential
	}
	plain, err := secret.Decrypt(ctx, r.keys, aad, p.envelope)
	if err != nil || len(plain) == 0 {
		clear(plain)
		return nil, errProviderCredential
	}
	return plain, nil
}

// vaultKVStore builds the configured KV v2 backend. An unconfigured deployment
// refuses rather than silently serving a vault_kv provider from another store.
func (r *Runtime) vaultKVStore(ctx context.Context) (*vaultkv.Store, []byte, error) {
	if r == nil || r.cfg.VaultKVAddr == "" || r.cfg.VaultKVToken == "" {
		return nil, nil, errProviderCredential
	}
	config := vaultkv.Config{BaseURL: r.cfg.VaultKVAddr, Mount: r.cfg.VaultKVMount}
	var store *vaultkv.Store
	if r.leaseTestBackend {
		// The stub is loopback http; production keeps requiring TLS and this flag
		// is never set by configuration.
		store = vaultkv.NewUnsafeStore(config, nil)
	} else {
		var err error
		store, err = vaultkv.NewStore(config, nil)
		if err != nil {
			return nil, nil, errProviderCredential
		}
	}
	return store, []byte(r.cfg.VaultKVToken), nil
}

// readVaultKVCredential loads the credential from the configured KV v2 mount.
// There is deliberately no fallback to the local envelope: a backend that cannot
// be read is an error, not a reason to try another store.
func (r *Runtime) readVaultKVCredential(ctx context.Context, secretRef string) ([]byte, error) {
	store, token, err := r.vaultKVStore(ctx)
	if err != nil {
		return nil, errProviderCredential
	}
	defer clear(token)
	values, err := store.Read(ctx, string(token), secretRef)
	if err != nil {
		return nil, errProviderCredential
	}
	credential := values["credential"]
	if credential == "" {
		return nil, errProviderCredential
	}
	return []byte(credential), nil
}

func safeCredentialValue(s string) bool {
	return s != "" && len(s) <= 48<<10 && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

// basicRegistryDriver reports whether a registry ecosystem authenticates with
// HTTP Basic. The three that do share one branch, so the scheme decision is in
// one place rather than duplicated per driver.
func basicRegistryDriver(driver string) bool {
	switch driver {
	case "maven", "nuget", "gems":
		return true
	}
	return false
}

// A bounded stripe table serializes refreshes for a provider without retaining IDs.
func (r *Runtime) lockProviderRefresh(id string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	lock := &r.oauthRefreshLocks[h.Sum32()%uint32(len(r.oauthRefreshLocks))]
	lock.Lock()
	return lock.Unlock
}

func (r *Runtime) providerProxyConfig(ctx context.Context, id string) (proxy.Config, string, error) {
	return r.providerProxyConfigFor(ctx, id, "", "")
}

// providerProxyConfigFor binds the proxy to the exact resource the engine
// authorized. OCI needs this because a distribution registry only accepts a
// bearer token minted for a specific repository scope, so the scope has to come
// from the decision rather than from anything the client sent.
func (r *Runtime) providerProxyConfigFor(ctx context.Context, id string, res resource.Resource, action resource.Action) (proxy.Config, string, error) {
	p, err := r.providerCredentialRow(ctx, id)
	proxyKinds := p.kind == "registry" || p.kind == "genericgit" || p.kind == "oauth2git"
	if err != nil || p.status != "active" || p.base == "" || !proxyKinds {
		return proxy.Config{}, "", errProviderCredential
	}
	if p.kind == "oauth2git" {
		unlock := r.lockProviderRefresh(id)
		defer unlock()
		p, err = r.providerCredentialRow(ctx, id)
		if err != nil || p.kind != "oauth2git" || p.status != "active" || p.base == "" {
			return proxy.Config{}, "", errProviderCredential
		}
	}
	var plain []byte
	if p.kind == "oauth2git" && p.backend == "vault_kv" {
		store, auth, storeErr := r.vaultKVStore(ctx)
		if storeErr != nil {
			return proxy.Config{}, "", errProviderCredential
		}
		defer clear(auth)
		p.vaultValues, p.vaultVersion, err = store.ReadVersion(ctx, string(auth), p.secretRef)
		if err != nil || p.vaultVersion <= 0 || p.vaultValues["credential"] == "" {
			return proxy.Config{}, "", errProviderCredential
		}
		plain = []byte(p.vaultValues["credential"])
	} else {
		plain, err = r.decryptProvider(ctx, id, p)
	}
	if err != nil {
		return proxy.Config{}, "", errProviderCredential
	}
	defer clear(plain)
	if p.kind == "registry" && resource.IsModelDriver(p.config.Driver) {
		return modelProxyConfig(p, string(plain), res, action)
	}
	// Admin's write-only credential supports a raw token/PAT, or a structured
	// {token,pat,username} secret. Username defaults to GitHub's PAT convention.
	var clientSecret string
	token, user := string(plain), p.config.Username
	if strings.HasPrefix(strings.TrimSpace(token), "{") {
		var wire struct {
			Refresh      string `json:"refresh_token"`
			ClientSecret string `json:"client_secret"`
			Token        string `json:"token"`
			PAT          string `json:"pat"`
			Username     string `json:"username"`
		}
		if json.Unmarshal(plain, &wire) != nil {
			return proxy.Config{}, "", errProviderCredential
		}
		token = wire.Token
		if token == "" {
			token = wire.PAT
		}
		if p.kind == "oauth2git" {
			if wire.Refresh != "" {
				token = wire.Refresh
			}
			clientSecret = wire.ClientSecret
		}
		if user == "" {
			user = wire.Username
		}
	}
	if !safeCredentialValue(token) {
		return proxy.Config{}, "", errProviderCredential
	}
	// A registry credential is either a static header or, for OCI, a per-request
	// token source. That decision is separated so it can be tested without a
	// database.
	if p.kind == "registry" {
		return registryCredential(p, token, user, res, action, r)
	}
	authorization := "Bearer " + token
	switch {
	case p.kind == "genericgit":
		if user == "" {
			user = "x-access-token"
		}
		if !safeCredentialValue(user) || strings.Contains(user, ":") {
			return proxy.Config{}, "", errProviderCredential
		}
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
	case p.kind == "oauth2git":
		// The stored credential is a refresh token, so a valid access token has to
		// be obtained before any upstream request. Keep the refresh bound to
		// this stream's lifetime. The refresher is request-local, so it does
		// not cache an access token across a credential or config change.
		cfg := oauth2Config(p.config)
		cfg.ClientSecret = clientSecret
		refresher, err := oauth2git.NewRefresher(cfg, nil)
		if err != nil {
			return proxy.Config{}, "", errProviderCredential
		}
		access, err := refresher.AccessToken(ctx, token)
		if err != nil {
			return proxy.Config{}, "", errProviderCredential
		}
		if next := access.RotatedRefresh; next != "" && next != token {
			// Once the issuer has rotated its grant, a disconnect must not cancel
			// the local commit. Bound the detached write and keep the stripe held.
			commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := r.storeRotatedOAuthRefresh(commitCtx, id, p, next, clientSecret); err != nil {
				return proxy.Config{}, "", errProviderCredential
			}
		}
		authorization = refresher.Authorization(access)
	}
	// Every authorized request reloads and decrypts the row: rotations take effect
	// immediately, with one DB read and two AEAD opens per request. No cache/TTL.
	return proxy.Config{BaseURL: p.base, AllowPrivateNetwork: p.config.AllowPrivateNetwork}, authorization, nil
}

// Compare the original SQLite envelope or Vault KV version before accepting a rotation.
func (r *Runtime) storeRotatedOAuthRefresh(ctx context.Context, id string, p providerCredentialRow, next, clientSecret string) error {
	if !safeCredentialValue(next) {
		return errProviderCredential
	}
	b, _ := json.Marshal(map[string]string{"refresh_token": next, "client_secret": clientSecret})
	if p.backend == "vault_kv" {
		defer clear(b)
		// Migration/rotation must not redirect this write to a different record.
		cur, err := r.providerCredentialRow(ctx, id)
		if err != nil || cur.kind != p.kind || cur.base != p.base || cur.backend != p.backend || cur.secretRef != p.secretRef || cur.status != "active" || cur.rawConfig != p.rawConfig {
			return errProviderCredential
		}
		store, auth, err := r.vaultKVStore(ctx)
		if err != nil {
			return errProviderCredential
		}
		defer clear(auth)
		if p.vaultValues == nil || p.vaultVersion <= 0 {
			return errProviderCredential
		}
		p.vaultValues["credential"] = string(b)
		if err := store.WriteVersion(ctx, string(auth), p.secretRef, p.vaultValues, p.vaultVersion); err != nil {
			return errProviderCredential
		}
		return nil
	}
	e, err := r.encryptProviderContext(ctx, id, b)
	if err != nil {
		return errProviderCredential
	}
	result, err := r.db.ExecContext(ctx, `UPDATE providers SET secrets_ciphertext=?,secrets_nonce=?,dek_wrapped=?,dek_wrapped_nonce=?,kek_version=?,crypto_version=?,updated_at=unixepoch() WHERE id=? AND status='active' AND kind='oauth2git' AND base_url=? AND secret_backend='sqlite' AND config_json=? AND secrets_ciphertext=?`, e.Ciphertext, e.Nonce, e.WrappedDEK, e.WrappedDEKNonce, e.KEKVersion, e.CryptoVersion, id, p.base, p.rawConfig, p.envelope.Ciphertext)
	if err != nil {
		return errProviderCredential
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return errProviderCredential
	}
	return nil
}

// registryCredential decides how a registry ecosystem presents its credential.
// OCI cannot use a static header at all, so it returns a per-request source and
// an empty static value; the rest return the exact header the ecosystem expects.
func registryCredential(p providerCredentialRow, token, user string, res resource.Resource, action resource.Action, owner *Runtime) (proxy.Config, string, error) {
	base := proxy.Config{BaseURL: p.base, AllowPrivateNetwork: p.config.AllowPrivateNetwork}
	switch p.config.Driver {
	case "pypi":
		if action == resource.PyPIFetch {
			origin, err := url.Parse(p.base)
			if err != nil || origin.Host == "" {
				return proxy.Config{}, "", errProviderCredential
			}
			base.RedirectGuard = pypiRedirectGuard(origin, res)
			base.PyPIIndexProject = res
			base.HideUpstreamLocation = true
		}
		if action == resource.PyPIPublish {
			if p.base == "https://pypi.org" || p.base == "https://pypi.org/" {
				base.BaseURL = "https://upload.pypi.org"
				user = "__token__"
			}
			if user == "" {
				user = "__token__"
			}
			if !safeCredentialValue(user) || strings.Contains(user, ":") {
				return proxy.Config{}, "", errProviderCredential
			}
			base.PyPILegacyUpload = true
			base.HideUpstreamLocation = true
			base.RedirectGuard = func(_, _ *url.URL) bool { return false }
			return base, "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token)), nil
		}
		return base, "Bearer " + token, nil
	case "oci":
		if p.config.OCIAnonymous {
			if token != anonymousOCICredential || action != resource.OCIPull {
				return proxy.Config{}, "", errProviderCredential
			}
			token, user = "", ""
		}
		// A distribution registry rejects Basic outright and answers with a
		// Bearer challenge pointing at its token service, so the PAT is only
		// usable there. Hand the proxy a source that mints the token per request
		// for this one authorized repository; the PAT never reaches the proxy.
		scope, ok := OCIScope(res, action)
		if !ok {
			return proxy.Config{}, "", errProviderCredential
		}
		var bearer proxy.BearerSource
		if owner != nil {
			bearer = owner.ociBearerSource(p, token, scope, user)
		}
		if bearer == nil {
			// No exchanger means no way to mint a token, so a static header would
			// only produce a 401. Fail closed rather than sending a credential the
			// registry is known to refuse.
			return proxy.Config{}, "", errProviderCredential
		}
		base.Bearer = bearer
		configureOCIRedirects(&base, res, action)
		return base, "", nil
	case "cargo":
		if action == resource.CargoPublish && (p.base == "https://index.crates.io" || p.base == "https://index.crates.io/") {
			base.BaseURL = "https://crates.io"
			base.AllowPrivateNetwork = false
		}
		base.CargoPublicArchives = true
		base.HideUpstreamLocation = true
		base.RedirectGuard = func(_, _ *url.URL) bool { return false }
		// Cargo's registry protocol sends a bare token in the Authorization
		// header, not a Bearer scheme.
		return base, token, nil
	case "hex":
		// Hex expects the API key in its own header rather than Authorization.
		// A nil Authorization removes the header entirely so two credential
		// channels are never sent at once.
		base.ExtraHeaders = http.Header{"Authorization": nil, "X-Hex-Api-Key": []string{token}}
		return base, "", nil
	default:
		if !basicRegistryDriver(p.config.Driver) {
			// npm and any driver added without an explicit scheme use the
			// default Bearer form.
			return base, "Bearer " + token, nil
		}
		if user == "" {
			user = "hufu-token"
		}
		if !safeCredentialValue(user) || strings.Contains(user, ":") {
			return proxy.Config{}, "", errProviderCredential
		}
		return base, "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token)), nil
	}
}

func upstreamHeaders(client map[string][]string, authorization string) http.Header {
	result := make(http.Header, len(client)+1)
	// Treat header names case-insensitively even for maps decoded from C4 JSON.
	// Strip Connection nominations before injecting our own Authorization so an
	// attacker cannot nominate it for later hop-by-hop removal in internal/proxy.
	blocked := map[string]bool{}
	for _, k := range []string{"authorization", "proxy-authorization", "cookie", "cookie2", "x-api-key", "x-auth-token", "x-access-token", "x-secret", "connection", "proxy-connection", "trailer"} {
		blocked[k] = true
	}
	for k, vs := range client {
		if strings.EqualFold(k, "Connection") {
			for _, v := range vs {
				for _, name := range strings.Split(v, ",") {
					blocked[strings.ToLower(strings.TrimSpace(name))] = true
				}
			}
		}
	}
	for k, vs := range client {
		if !blocked[strings.ToLower(k)] {
			for _, v := range vs {
				result.Add(k, v)
			}
		}
	}
	result.Set("Authorization", authorization)
	return result
}
