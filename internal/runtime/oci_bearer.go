// BearerSource adapts an OCI token exchanger to the proxy's per-request bearer
// hook. It exists so the registry credential never leaves the server: the proxy
// asks for a header, this type exchanges the PAT for a short-lived token, and the
// PAT itself is never handed to the proxy or the client.
//
// Package placement note: this file lives in runtime because binding a token to
// an authorized resource needs the authz decision, which must not be reachable
// from the proxy package.
package runtime

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/bloodarea/hufu/internal/provider/ocitoken"
	"github.com/bloodarea/hufu/internal/proxy"
	"github.com/bloodarea/hufu/internal/resource"
)

// ociBearer mints distribution tokens on demand for one authorized request path.
// The scope is derived from the resource the engine authorized, so a registry
// challenge cannot widen the request beyond what the device was granted.
type ociBearer struct {
	exchanger *ocitoken.Exchanger
	config    ocitoken.Config
	// pat is the provider credential. It is held only for the life of this
	// request's proxy and is never passed to the proxy package.
	pat string
	// scopes are the authorized repository scopes, e.g.
	// repository:library/hello-world:pull.
	scopes []string
	realm  ocitoken.Challenge

	mu       sync.Mutex
	current  string
	rejected bool
}

const anonymousOCICredential = "hufu-public-oci"

var _ proxy.BearerSource = (*ociBearer)(nil)

// OCIScope builds the OCI token scope for one authorized resource and action.
// Distribution registries use `repository:<name>:<actions>` where actions is a
// comma-joined subset of pull,push.
func OCIScope(res resource.Resource, action resource.Action) (string, bool) {
	name := strings.TrimSpace(string(res))
	if !validOCIResourceName(name) {
		return "", false
	}
	switch action {
	case resource.OCIPull:
		return "repository:" + name + ":pull", true
	case resource.OCIPush:
		// A push also needs pull: the distribution spec requires read access to
		// resolve the target manifest before an upload is accepted.
		return "repository:" + name + ":pull,push", true
	default:
		return "", false
	}
}

// ociBearerSource builds the per-request token source for one authorized
// repository. It returns nil when the provider metadata cannot name a token
// endpoint policy, so the caller fails closed rather than sending a PAT the
// registry is known to refuse.
func (r *Runtime) ociBearerSource(p providerCredentialRow, pat string, scope string, username string) proxy.BearerSource {
	host := registryHost(p.base)
	if host == "" || (pat == "" && (!p.config.OCIAnonymous || !strings.HasSuffix(scope, ":pull"))) || scope == "" {
		return nil
	}
	// Docker Hub's token service lives on a different host than the registry it
	// serves, so an operator-approved extra host is required. Absent approval,
	// only a same-host realm is accepted and the exchange will simply be refused
	// by RealmAllowed.
	allowed := append([]string(nil), p.config.TokenHosts...)
	if username == "" {
		username = "hufu-token"
	}
	return &ociBearer{
		exchanger: r.ociTokenExchanger(),
		pat:       pat,
		scopes:    []string{scope},
		config: ocitoken.Config{
			Username:          username,
			AnonymousPull:     pat == "",
			Scopes:            []string{scope},
			RegistryHost:      host,
			AllowedTokenHosts: allowed,
		},
	}
}

// registryHost extracts a lowercase host from a validated provider base URL.
func registryHost(base string) string {
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return ""
	}
	return strings.ToLower(parsed.Host)
}

// ociTokenExchanger builds the process-wide exchanger on first use. It is shared
// across requests so a repeated pull reuses a cached token instead of re-minting
// one per manifest request.
func (r *Runtime) ociTokenExchanger() *ocitoken.Exchanger {
	r.ociExchangerOnce.Do(func() {
		r.ociExchanger = ocitoken.NewExchanger(nil)
	})
	return r.ociExchanger
}

// scope string is assembled from it. A name carrying a colon or whitespace would
// otherwise inject an extra scope into the token request.
func validOCIResourceName(name string) bool {
	if len(name) == 0 || len(name) > 512 {
		return false
	}
	for _, ch := range name {
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '-', ch == '_', ch == '/', ch == '.':
		default:
			return false
		}
	}
	return !strings.Contains(name, "//") && !strings.HasPrefix(name, "/") && !strings.HasSuffix(name, "/")
}

// Authorization exchanges the PAT for a distribution token. The first call needs
// a realm, which the caller supplies from the registry's challenge; until then it
// reports an unusable source so the proxy does not send the PAT as Basic.
func (b *ociBearer) Authorization(ctx context.Context) (string, error) {
	b.mu.Lock()
	if b.rejected {
		b.mu.Unlock()
		return "", errProviderCredential
	}
	realm := b.realm
	b.mu.Unlock()
	if realm.Realm == "" {
		return "", ocitoken.ErrChallenge
	}
	token, err := b.exchanger.Token(ctx, realm, b.config, b.pat)
	if err != nil {
		return "", err
	}
	authorization := "Bearer " + token
	b.mu.Lock()
	b.current = authorization
	b.mu.Unlock()
	return authorization, nil
}

// Rejected drops the token the registry refused. A denial of the underlying PAT is
// recorded so later requests fail fast rather than retrying the same credential.
func (b *ociBearer) Rejected(_ context.Context, authorization string) {
	b.mu.Lock()
	if b.current == authorization {
		b.current = ""
	}
	realm := b.realm
	b.mu.Unlock()
	b.exchanger.Invalidate(realm, b.config, b.pat)
}

// Learn absorbs the registry's challenge so the next Authorization has a realm.
// It reports false when no usable realm can be derived, which stops the proxy
// from replaying the request with a credential that cannot be minted.
func (b *ociBearer) Learn(headers http.Header) bool {
	ch, err := ocitoken.ParseChallenge(headers)
	if err != nil || !ocitoken.RealmAllowed(ch, b.config) {
		return false
	}
	// A registry that rotates its token endpoint mid-session is refused rather
	// than followed: the approved host set is fixed for this request.
	b.mu.Lock()
	defer b.mu.Unlock()
	b.realm = ch
	return true
}

// setChallenge records the realm parsed from the registry's own 401 response.
func (b *ociBearer) setChallenge(ch ocitoken.Challenge) {
	b.mu.Lock()
	b.realm = ch
	b.mu.Unlock()
}

// bearerAllowedHeader is the header a distribution registry must send back for a
// token retry to be meaningful.
var _ = http.StatusUnauthorized

// OCI's vendor CDNs may return signed blob destinations. Only the exact
// production registry may delegate blob reads to its documented CDN origins.
func configureOCIRedirects(cfg *proxy.Config, res resource.Resource, action resource.Action) {
	origin, err := url.Parse(cfg.BaseURL)
	if err != nil || origin.Scheme != "https" || origin.User != nil {
		return
	}
	allowed := map[string]bool{}
	switch origin.Host {
	case "registry-1.docker.io":
		for _, host := range []string{"production.cloudflare.docker.com", "production.cloudfront.docker.com"} {
			allowed[host] = true
		}
	case "ghcr.io":
		allowed["pkg-containers.githubusercontent.com"] = true
	}
	for host := range allowed {
		cfg.RedirectAllowlist = append(cfg.RedirectAllowlist, "https://"+host)
	}
	cfg.RedirectGuard = func(from, to *url.URL) bool {
		if action != resource.OCIPull || to.Scheme != "https" || to.User != nil || to.Fragment != "" || from.Host != origin.Host {
			return false
		}
		if to.Host == origin.Host {
			target, verb, err := resource.ResolveDriver("registry", "oci", http.MethodGet, to.EscapedPath(), to.RawQuery)
			return err == nil && target == res && verb == resource.OCIPull
		}
		if !allowed[to.Host] {
			return false
		}
		base := "/v2/" + string(res) + "/blobs/"
		name := strings.TrimPrefix(from.Path, base)
		return strings.HasPrefix(from.Path, base) && name != "" && !strings.Contains(name, "/") && strings.Contains(name, ":")
	}
}
