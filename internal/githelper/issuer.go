// 注意事项：服务端授权必须默认拒绝；先加密持久化再返回短票，永不返回 App 密钥。
package githelper

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/bloodarea/hufu/internal/provider/githubapp"
	"github.com/bloodarea/hufu/internal/secret"
)

type TokenAPI interface {
	CreateInstallationToken(context.Context, string, githubapp.TokenRequest, time.Duration) (githubapp.InstallationToken, error)
	RevokeInstallationToken(context.Context, string) (githubapp.RevokeResult, error)
}

// Provider is returned only by a server-configured source. API's base URL must
// never originate in Query. Its long-lived key is excluded from JSON and fmt.
type Provider struct {
	API           TokenAPI
	AppID         string
	PrivateKeyPEM []byte `json:"-"`
}

func (Provider) String() string     { return "githelper.Provider{private credentials:[REDACTED]}" }
func (p Provider) GoString() string { return p.String() }

type ProviderSource interface {
	Provider(context.Context, string) (Provider, error)
}

// Grant is an explicit server-side authorization decision. Authorizers must
// check current device/provider state, exact repository and read/write policy.
// MaxTTL is the policy max_ttl_sec, never a client-supplied TTL hint.
type Grant struct {
	ProviderID     string
	Resource       string
	InstallationID int64
	RepositoryID   int64
	Contents       githubapp.ContentsPermission
	TTL            time.Duration
	MaxTTL         time.Duration
}
type GrantAuthorizer interface {
	AuthorizeShortToken(context.Context, string, Query) (Grant, error)
}
type IssuerOptions struct {
	Store      CredentialStore
	Keys       secret.KeyProvider
	KEKVersion uint32
	Providers  ProviderSource
	Authorizer GrantAuthorizer
	Now        func() time.Time
}
type Issuer struct{ options IssuerOptions }

func NewIssuer(opts IssuerOptions) (*Issuer, error) {
	if opts.Store == nil || opts.Keys == nil || opts.KEKVersion == 0 || opts.Providers == nil || opts.Authorizer == nil {
		return nil, ErrInvalidRequest
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Issuer{options: opts}, nil
}

// Issue binds the caller-supplied authenticated device ID to the encrypted row.
// Raw JSON error values are never returned or logged.
func (s *Issuer) Issue(ctx context.Context, deviceID string, q Query) (ShortToken, error) {
	if s == nil || deviceID == "" || q.validate() != nil {
		return ShortToken{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, HelperTimeout)
	defer cancel()
	g, err := s.options.Authorizer.AuthorizeShortToken(ctx, deviceID, q)
	if err != nil {
		return ShortToken{}, ErrDenied
	}
	if g.ProviderID == "" || g.Resource == "" || g.InstallationID <= 0 || g.RepositoryID <= 0 || (g.Contents != githubapp.ContentsRead && g.Contents != githubapp.ContentsWrite) || g.MaxTTL <= 0 || g.TTL < 0 {
		return ShortToken{}, ErrDenied
	}
	ttl := g.TTL
	if ttl == 0 {
		ttl = min(g.MaxTTL, githubapp.MaxTokenTTL)
	}
	if ttl > g.MaxTTL || ttl > githubapp.MaxTokenTTL {
		return ShortToken{}, ErrDenied
	}
	provider, err := s.options.Providers.Provider(ctx, g.ProviderID)
	if err != nil || provider.API == nil {
		return ShortToken{}, ErrUnavailable
	}
	jwt, err := githubapp.NewAppJWT(provider.AppID, provider.PrivateKeyPEM)
	if err != nil {
		return ShortToken{}, ErrUnavailable
	}
	id, err := newID()
	if err != nil {
		return ShortToken{}, ErrUnavailable
	}
	started := s.options.Now().UTC()
	recovery := Record{ID: id, DeviceID: deviceID, ProviderID: g.ProviderID, Resource: g.Resource, IssuedAt: started, Deadline: started, Envelope: secret.Envelope{KEKVersion: s.options.KEKVersion}}
	token, err := provider.API.CreateInstallationToken(ctx, jwt, githubapp.TokenRequest{InstallationID: g.InstallationID, RepositoryID: g.RepositoryID, Contents: g.Contents, TTL: ttl}, g.MaxTTL)
	if err != nil {
		var pending *githubapp.TokenResponseError
		if errors.As(err, &pending) && pending.PendingRevocationToken() != "" {
			recoveryCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			record, e := s.encrypt(recoveryCtx, id, deviceID, g, started, started, secretHandle{Token: pending.PendingRevocationToken()}, "revoke_pending")
			if e != nil {
				return ShortToken{}, s.cleanup(provider.API, pending.PendingRevocationToken(), &recovery)
			}
			if s.options.Store.Insert(recoveryCtx, record) != nil {
				return ShortToken{}, s.cleanup(provider.API, pending.PendingRevocationToken(), &record)
			}
		}
		return ShortToken{}, ErrUnavailable
	}
	deadline := minTime(token.LocalEnforcementWindow, started.Add(ttl), token.ExpiresAt)
	if !validToken(token.Token) || !deadline.After(s.options.Now()) || !token.ExpiresAt.After(s.options.Now()) {
		return ShortToken{}, s.cleanup(provider.API, token.Token, &recovery)
	}
	record, err := s.encrypt(ctx, id, deviceID, g, started, deadline, secretHandle{Token: token.Token, UpstreamExpiresAt: token.ExpiresAt}, "active")
	if err != nil {
		return ShortToken{}, s.cleanup(provider.API, token.Token, &recovery)
	}
	if err = s.options.Store.Insert(ctx, record); err != nil {
		return ShortToken{}, s.cleanup(provider.API, token.Token, &record)
	}
	// Recheck after durable insertion, closing a revoke-during-mint race. The
	// worker also compensates revoked devices if this process stops before Wake.
	active, err := s.options.Store.Active(ctx, id, s.options.Now())
	if err != nil || !active {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = s.options.Store.QueueDevice(cleanupCtx, deviceID, s.options.Now())
		return ShortToken{}, ErrDenied
	}
	return ShortToken{Token: token.Token, CredentialID: id, LocalEnforcementWindow: deadline, UpstreamExpiresAt: token.ExpiresAt}, nil
}

// secretHandle remains encrypted at rest; true upstream expiry is not confused
// with the earlier local revocation deadline.
type secretHandle struct {
	Token             string    `json:"token"`
	UpstreamExpiresAt time.Time `json:"upstream_expires_at"`
}

func (secretHandle) String() string     { return "githelper.handle[REDACTED]" }
func (h secretHandle) GoString() string { return h.String() }
func aadFor(r Record) (secret.AAD, error) {
	return secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(r.ID), secret.PrincipalID(r.ProviderID), secret.Purpose("revoke_handle"), r.Envelope.KEKVersion)
}
func (s *Issuer) encrypt(ctx context.Context, id, deviceID string, g Grant, issued, deadline time.Time, handle secretHandle, status string) (Record, error) {
	r := Record{ID: id, DeviceID: deviceID, ProviderID: g.ProviderID, Resource: g.Resource, Status: status, IssuedAt: issued, Deadline: deadline}
	r.Envelope.KEKVersion = s.options.KEKVersion
	aad, err := aadFor(r)
	if err != nil {
		return Record{}, ErrStore
	}
	plain, err := json.Marshal(handle)
	if err != nil {
		return Record{}, ErrStore
	}
	defer clear(plain)
	r.Envelope, err = secret.Encrypt(ctx, s.options.Keys, aad, plain)
	if err != nil {
		return Record{}, ErrStore
	}
	if status == "revoke_pending" {
		r.NextRetryAt = issued
	}
	return r, nil
}
func (s *Issuer) cleanup(api TokenAPI, token string, record *Record) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := api.RevokeInstallationToken(ctx, token)
	if err == nil && result == githubapp.RevokeSucceeded {
		return ErrStore
	}
	if record != nil {
		// A timed-out DELETE must not consume the persistence recovery budget.
		persistCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		pending := *record
		if len(pending.Envelope.Ciphertext) == 0 {
			g := Grant{ProviderID: pending.ProviderID, Resource: pending.Resource}
			var encryptErr error
			pending, encryptErr = s.encrypt(persistCtx, pending.ID, pending.DeviceID, g, pending.IssuedAt, pending.IssuedAt, secretHandle{Token: token}, "revoke_pending")
			if encryptErr != nil {
				return ErrCleanupPending
			}
		}
		pending.Status = "revoke_pending"
		pending.Deadline = pending.IssuedAt
		pending.NextRetryAt = s.options.Now()
		if s.options.Store.Insert(persistCtx, pending) == nil {
			return ErrStore
		}
	}
	return ErrCleanupPending
}
func newID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
func minTime(ts ...time.Time) time.Time {
	out := ts[0]
	for _, t := range ts[1:] {
		if t.Before(out) {
			out = t
		}
	}
	return out
}
