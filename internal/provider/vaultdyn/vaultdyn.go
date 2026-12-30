// Package vaultdyn adapts HashiCorp Vault / OpenBao dynamic secret engines to the
// lease lifecycle the runtime already tracks.
//
// A dynamic credential is short-lived by construction: Vault issues an account
// (database user, cloud STS token, SSH OTP) together with a lease_id, and the
// credential is only trustworthy while the lease is revocable. The lease_id is a
// revocation handle and is treated as a credential: encrypted at rest, never sent
// to the client and never logged.
//
// 注意事项：遵循 AGENTS.md > .agents/skills/ > 文件头注释；lease_id 属敏感撤销
// 句柄必须加密落库；回收失败保留 pending 并重试，不能先标记成功；目标进程直连
// 数据库/云 API，数据面不经 Hufu 中转。
package vaultdyn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidConfig   = errors.New("vaultdyn: invalid configuration")
	ErrLeaseIssuance   = errors.New("vaultdyn: lease issuance failed")
	ErrLeaseDenied     = errors.New("vaultdyn: lease denied")
	ErrRevokeFailed    = errors.New("vaultdyn: revoke failed")
	ErrRevokeUncertain = errors.New("vaultdyn: revoke outcome unknown")
)

// Config describes one Vault provider. BaseURL, mounts and role come from admin
// metadata; the token is a server-held credential supplied per request.
type Config struct {
	// BaseURL is the Vault address, for example https://vault.example.com:8200.
	BaseURL string
	// Mount is the dynamic engine mount, for example "database" or "aws".
	Mount string
	// Role is the Vault role to bind, for example "app-readonly".
	Role string
	// Namespace is the optional Vault Enterprise namespace.
	Namespace string
	// Engine selects the response shape: "database", "aws", "ssh" or "generic".
	Engine string
	// SSHTargetIP is the literal target for the SSH OTP engine, fixed by an admin.
	SSHTargetIP string
	// MaxTTLSec caps the lease duration the server will accept. A lease longer
	// than this is rejected rather than silently shortened.
	MaxTTLSec int64
}

// Validate rejects configurations that cannot be addressed safely.
func (c Config) Validate() error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || strings.TrimSuffix(u.Path, "/") != "" {
		return ErrInvalidConfig
	}
	if !validSegment(c.Mount) || !validSegment(c.Role) {
		return ErrInvalidConfig
	}
	if c.Namespace != "" && !validSegment(c.Namespace) {
		return ErrInvalidConfig
	}
	switch c.Engine {
	case "ssh":
		target, err := netip.ParseAddr(c.SSHTargetIP)
		if err != nil || target.Zone() != "" || !target.Unmap().IsGlobalUnicast() {
			return ErrInvalidConfig
		}
	case "database", "aws", "generic":
		if c.SSHTargetIP != "" {
			return ErrInvalidConfig
		}
	default:
		return ErrInvalidConfig
	}
	if c.MaxTTLSec < 0 || c.MaxTTLSec > 86400 {
		return ErrInvalidConfig
	}
	return nil
}

// Credential is the material handed to the target process. Which fields are set
// depends on the engine; the caller decides what to print based on the engine.
type Credential struct {
	Engine   string
	Username string
	Password string
	// Token carries cloud STS credentials as a serialized JSON object. It is
	// sensitive and must be handed to the process environment, never logged.
	Token string
	// LeaseID is the revocation handle. It must be encrypted before persistence
	// and must never reach the client.
	LeaseID string
	// ExpiresAt is the authoritative end of the lease as reported by Vault.
	ExpiresAt time.Time
	// Revocable reports whether Vault returned a lease_id. Without one, the
	// credential's TTL is the only protection and that risk must be surfaced.
	Revocable bool
}

// Client issues and revokes leases against one Vault provider.
type Client struct {
	config Config
	client *http.Client
	now    func() time.Time
}

// NewClient validates the configuration and copies the supplied client with
// redirects disabled, so a Vault redirect cannot carry the token elsewhere.
func NewClient(config Config, client *http.Client) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copied.Timeout == 0 || copied.Timeout > 30*time.Second {
		copied.Timeout = 30 * time.Second
	}
	return &Client{config: config, client: &copied, now: time.Now}, nil
}

// NewUnsafeClient builds a client without the https requirement. It exists only
// so tests can target a loopback stub; production code must use NewClient.
func NewUnsafeClient(config Config, client *http.Client) *Client {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copied.Timeout == 0 || copied.Timeout > 30*time.Second {
		copied.Timeout = 30 * time.Second
	}
	return &Client{config: config, client: &copied, now: time.Now}
}

// SetClock overrides the clock for tests.
func (c *Client) SetClock(now func() time.Time) {
	if now != nil {
		c.now = now
	}
}

// credentialPath is the Vault path that issues a dynamic credential for a role.
func (c *Client) credentialPath() string {
	switch c.config.Engine {
	case "database":
		return "/v1/" + c.config.Mount + "/creds/" + c.config.Role
	case "aws":
		return "/v1/" + c.config.Mount + "/sts/" + c.config.Role
	case "ssh":
		return "/v1/" + c.config.Mount + "/creds/" + c.config.Role
	default:
		return "/v1/" + c.config.Mount + "/creds/" + c.config.Role
	}
}

// Issue requests a dynamic credential. The supplied Vault token authenticates the
// request and is never returned or logged.
func (c *Client) Issue(ctx context.Context, vaultToken string) (Credential, error) {
	if vaultToken == "" {
		return Credential{}, ErrLeaseDenied
	}
	method := http.MethodPost
	var body io.Reader
	switch c.config.Engine {
	case "database":
		// The database engine exposes a read operation with no request body.
		method = http.MethodGet
	case "ssh":
		// SSH OTP takes a target IP, not a client-supplied hostname or TTL.
		encoded, err := json.Marshal(map[string]string{"ip": c.config.SSHTargetIP})
		if err != nil {
			return Credential{}, ErrInvalidConfig
		}
		body = bytes.NewReader(encoded)
	default:
		payload := map[string]string{}
		if c.config.MaxTTLSec > 0 {
			payload["ttl"] = strconv.FormatInt(c.config.MaxTTLSec, 10) + "s"
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return Credential{}, ErrInvalidConfig
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.config.BaseURL, "/")+c.credentialPath(), body)
	if err != nil {
		return Credential{}, ErrInvalidConfig
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Vault-Token", vaultToken)
	if c.config.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.config.Namespace)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: transport", ErrLeaseIssuance)
	}
	defer resp.Body.Close()
	payload, err := readBounded(resp.Body)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: body", ErrLeaseIssuance)
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return Credential{}, ErrLeaseDenied
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Credential{}, fmt.Errorf("%w: status %d", ErrLeaseIssuance, resp.StatusCode)
	}
	return c.parse(payload)
}

// parse reads the engine-specific response. The lease is rejected when it exceeds
// the configured cap, because silently shortening it would misrepresent the risk.
func (c *Client) parse(payload []byte) (Credential, error) {
	var envelope struct {
		LeaseID       string `json:"lease_id"`
		LeaseDuration int64  `json:"lease_duration"`
		Renewable     bool   `json:"renewable"`
		Data          map[string]any
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return Credential{}, fmt.Errorf("%w: decode", ErrLeaseIssuance)
	}
	clear(payload)
	credential := Credential{Engine: c.config.Engine, LeaseID: envelope.LeaseID, Revocable: envelope.LeaseID != ""}
	// A syntactically valid upstream lease may already exist even if it
	// doesn't satisfy our limits. Return only its handle on rejection so
	// the daemon can persist a cleanup job without issuing any secret.
	rejected := func(err error) (Credential, error) {
		return Credential{Engine: credential.Engine, LeaseID: credential.LeaseID, Revocable: credential.Revocable, ExpiresAt: credential.ExpiresAt}, err
	}
	if envelope.LeaseDuration <= 0 || envelope.LeaseDuration > int64((1<<63-1)/time.Second) {
		return rejected(fmt.Errorf("%w: lease duration invalid", ErrLeaseIssuance))
	}
	credential.ExpiresAt = c.now().Add(time.Duration(envelope.LeaseDuration) * time.Second)
	if c.config.MaxTTLSec > 0 && envelope.LeaseDuration > c.config.MaxTTLSec {
		// The caller asked for a short lease and Vault granted a longer one.
		return rejected(ErrLeaseIssuance)
	}
	// Data may be nested under "data" depending on the engine/version.
	if nested, ok := envelope.Data["data"].(map[string]any); ok {
		envelope.Data = nested
	}
	if envelope.Data == nil {
		return rejected(fmt.Errorf("%w: no data", ErrLeaseIssuance))
	}
	switch c.config.Engine {
	case "database":
		credential.Username = stringField(envelope.Data, "username")
		credential.Password = stringField(envelope.Data, "password")
		if credential.Username == "" || credential.Password == "" {
			return rejected(fmt.Errorf("%w: database credential incomplete", ErrLeaseIssuance))
		}
	case "aws":
		fields := envelope.Data
		if wrapped, ok := fields["credential"]; ok {
			var valid bool
			fields, valid = wrapped.(map[string]any)
			if !valid {
				return rejected(fmt.Errorf("%w: AWS credential format", ErrLeaseIssuance))
			}
		}
		// STS responses need all three components. Do not accept an unrelated
		// opaque blob or send arbitrary issuer fields to the child process.
		session := stringField(fields, "security_token")
		if session == "" {
			session = stringField(fields, "session_token")
		}
		aws := map[string]string{
			"access_key":     stringField(fields, "access_key"),
			"secret_key":     stringField(fields, "secret_key"),
			"security_token": session,
		}
		for _, value := range aws {
			if value == "" || len(value) > 32<<10 || strings.ContainsAny(value, "\x00\r\n") {
				return rejected(fmt.Errorf("%w: AWS credential incomplete", ErrLeaseIssuance))
			}
		}
		encoded, _ := json.Marshal(aws)
		credential.Token = string(encoded)
	case "ssh":
		credential.Username = stringField(envelope.Data, "username")
		credential.Token = stringField(envelope.Data, "key")
		if credential.Token == "" {
			return rejected(fmt.Errorf("%w: ssh credential incomplete", ErrLeaseIssuance))
		}
	default:
		credential.Username = stringField(envelope.Data, "username")
		credential.Password = stringField(envelope.Data, "password")
		if credential.Username == "" && credential.Password == "" {
			encoded, err := json.Marshal(envelope.Data)
			if err != nil {
				return rejected(fmt.Errorf("%w: generic credential", ErrLeaseIssuance))
			}
			credential.Token = string(encoded)
		}
	}
	return credential, nil
}

// Revoke asks Vault to revoke the lease. A 204 or a 404 (already revoked) is
// success; any other outcome leaves the credential revoke_pending so the runtime
// retries instead of reporting a revocation that did not happen.
func (c *Client) Revoke(ctx context.Context, vaultToken, leaseID string) error {
	if leaseID == "" {
		return ErrRevokeFailed
	}
	if vaultToken == "" {
		return ErrRevokeFailed
	}
	// Both Vault and OpenBao queue revocation by default; wait for completion
	// before allowing the runtime to mark a lease revoked.
	body, err := json.Marshal(struct {
		LeaseID string `json:"lease_id"`
		Sync    bool   `json:"sync"`
	}{LeaseID: leaseID, Sync: true})
	if err != nil {
		return ErrInvalidConfig
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(c.config.BaseURL, "/")+"/v1/sys/leases/revoke", bytes.NewReader(body))
	if err != nil {
		return ErrInvalidConfig
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", vaultToken)
	if c.config.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.config.Namespace)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		// A transport failure leaves the outcome genuinely unknown.
		return ErrRevokeUncertain
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode == http.StatusNoContent, resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusNotFound:
		// Already gone: the lease cannot be reused, so this is a success.
		return nil
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusUnauthorized:
		return ErrRevokeFailed
	default:
		return ErrRevokeUncertain
	}
}

func readBounded(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, 64<<10))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func stringField(data map[string]any, key string) string {
	value, _ := data[key].(string)
	return value
}

func validSegment(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '/') {
			return false
		}
	}
	return !strings.Contains(value, "//") && !strings.HasPrefix(value, "/") && !strings.HasSuffix(value, "/")
}
