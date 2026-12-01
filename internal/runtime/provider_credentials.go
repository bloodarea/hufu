// Provider credentials are decrypted only inside the server for an authorized operation.
// Never log plaintext/envelopes or forward client authentication. No decrypted credential cache is kept.
package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode"

	"github.com/bloodarea/hufu/internal/proxy"
	"github.com/bloodarea/hufu/internal/secret"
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
}

type providerCredentialRow struct {
	kind, base, status string
	config             providerRuntimeConfig
	envelope           secret.Envelope
}

func (r *Runtime) providerCredentialRow(ctx context.Context, id string) (providerCredentialRow, error) {
	var p providerCredentialRow
	var raw, backend string
	var expires int64
	if r == nil || r.db == nil || r.keys == nil {
		return p, errProviderCredential
	}
	err := r.db.QueryRowContext(ctx, `SELECT kind,base_url,status,config_json,secret_backend,token_expires_at,secrets_ciphertext,secrets_nonce,dek_wrapped,dek_wrapped_nonce,kek_version,crypto_version FROM providers WHERE id=?`, id).Scan(&p.kind, &p.base, &p.status, &raw, &backend, &expires, &p.envelope.Ciphertext, &p.envelope.Nonce, &p.envelope.WrappedDEK, &p.envelope.WrappedDEKNonce, &p.envelope.KEKVersion, &p.envelope.CryptoVersion)
	if err != nil || backend != "sqlite" || len(p.envelope.Ciphertext) == 0 || json.Unmarshal([]byte(raw), &p.config) != nil {
		return providerCredentialRow{}, errProviderCredential
	}
	return p, nil
}

func (r *Runtime) decryptProvider(ctx context.Context, id string, p providerCredentialRow) ([]byte, error) {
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

func safeCredentialValue(s string) bool {
	return s != "" && len(s) <= 48<<10 && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

func (r *Runtime) providerProxyConfig(ctx context.Context, id string) (proxy.Config, string, error) {
	p, err := r.providerCredentialRow(ctx, id)
	if err != nil || p.status != "active" || p.base == "" || (p.kind != "registry" && p.kind != "genericgit") {
		return proxy.Config{}, "", errProviderCredential
	}
	plain, err := r.decryptProvider(ctx, id, p)
	if err != nil {
		return proxy.Config{}, "", errProviderCredential
	}
	defer clear(plain)
	// Admin's write-only credential supports a raw token/PAT, or a structured
	// {token,pat,username} secret. Username defaults to GitHub's PAT convention.
	token, user := string(plain), p.config.Username
	if strings.HasPrefix(strings.TrimSpace(token), "{") {
		var wire struct {
			Token    string `json:"token"`
			PAT      string `json:"pat"`
			Username string `json:"username"`
		}
		if json.Unmarshal(plain, &wire) != nil {
			return proxy.Config{}, "", errProviderCredential
		}
		token = wire.Token
		if token == "" {
			token = wire.PAT
		}
		if wire.Username != "" {
			user = wire.Username
		}
	}
	if !safeCredentialValue(token) {
		return proxy.Config{}, "", errProviderCredential
	}
	authorization := "Bearer " + token
	if p.kind == "genericgit" {
		if user == "" {
			user = "x-access-token"
		}
		if !safeCredentialValue(user) || strings.Contains(user, ":") {
			return proxy.Config{}, "", errProviderCredential
		}
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
	}
	// Every authorized request reloads and decrypts the row: rotations take effect
	// immediately, with one DB read and two AEAD opens per request. No cache/TTL.
	return proxy.Config{BaseURL: p.base, AllowPrivateNetwork: p.config.AllowPrivateNetwork}, authorization, nil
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
