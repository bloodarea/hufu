// Browser OAuth Git onboarding. The callback page is inert until the browser
// completes it with the original administrator session and same-origin CSRF.
package runtime

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/provider/oauth2git"
)

const oauthGitCallback = "/oauth/git/callback"

type oauthGitDraft struct {
	input              adminProviderInput
	session            string
	verifier, redirect string
	config             oauth2git.Config
	expires            time.Time
	timer              *time.Timer
}
type oauthGitOnboarding struct {
	mu      sync.Mutex
	pending map[string]oauthGitDraft
}

func oauthGitEndpoint(raw string) *url.URL {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "\\\r\n\t ") {
		return nil
	}
	return u
}

func (r *Runtime) beginOAuthGit(origin string, flows *oauthGitOnboarding) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var input struct {
			Provider         adminProviderInput `json:"provider"`
			AuthorizationURL string             `json:"authorization_url"`
			ClientSecret     string             `json:"client_secret"`
		}
		if !adminDecode(w, req, &input) {
			return
		}
		session, ok := admin.SessionFromContext(req.Context())
		cfg, valid := parseAdminProviderConfig("oauth2git", input.Provider.BaseURL, input.Provider.Config)
		base, auth, token := oauthGitEndpoint(input.Provider.BaseURL), oauthGitEndpoint(input.AuthorizationURL), oauthGitEndpoint(cfg.TokenURL)
		callback := oauthGitEndpoint(origin + oauthGitCallback)
		if !ok || session.Ref == "" || !valid || input.Provider.Kind != "oauth2git" || input.Provider.Credential != "" ||
			strings.TrimSpace(input.Provider.Name) == "" || len(input.Provider.Name) > 255 || base == nil || auth == nil || token == nil ||
			callback == nil || callback.Path != oauthGitCallback || !strings.EqualFold(base.Host, auth.Host) || !strings.EqualFold(base.Host, token.Host) ||
			auth.EscapedPath() == token.EscapedPath() || auth.Path == "" || token.Path == "" || len(cfg.Scopes) == 0 {
			adminError(w, 400, "invalid_oauth_configuration")
			return
		}
		oauth := oauth2Config(cfg)
		oauth.ClientSecret = input.ClientSecret
		if oauth.Validate() != nil {
			adminError(w, 400, "invalid_oauth_configuration")
			return
		}
		state := base64.RawURLEncoding.EncodeToString(randBytesOAuth())
		verifier := base64.RawURLEncoding.EncodeToString(randBytesOAuth())
		digest := sha256.Sum256([]byte(verifier))
		now := time.Now()
		flows.mu.Lock()
		for k, v := range flows.pending {
			if !now.Before(v.expires) {
				v.timer.Stop()
				delete(flows.pending, k)
			}
		}
		if len(flows.pending) >= 128 {
			flows.mu.Unlock()
			adminError(w, 503, "oauth_unavailable")
			return
		}
		timer := time.AfterFunc(4*time.Minute, func() {
			flows.mu.Lock()
			delete(flows.pending, state)
			flows.mu.Unlock()
		})
		flows.pending[state] = oauthGitDraft{input: input.Provider, session: session.Ref, verifier: verifier, redirect: callback.String(), config: oauth, expires: now.Add(4 * time.Minute), timer: timer}
		flows.mu.Unlock()
		q := url.Values{"response_type": {"code"}, "client_id": {oauth.ClientID}, "redirect_uri": {callback.String()}, "state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"}}
		if len(oauth.Scopes) > 0 {
			q.Set("scope", strings.Join(oauth.Scopes, " "))
		}
		auth.RawQuery = q.Encode()
		w.Header().Set("Cache-Control", "no-store")
		adminJSON(w, 200, map[string]string{"authorization_url": auth.String()})
	}
}

func randBytesOAuth() []byte { b := make([]byte, 32); rand.Read(b); return b }

func (r *Runtime) finishOAuthGit(flows *oauthGitOnboarding) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var input struct {
			State  string `json:"state"`
			Code   string `json:"code"`
			Denied bool   `json:"denied"`
		}
		if !adminDecode(w, req, &input) {
			return
		}
		session, ok := admin.SessionFromContext(req.Context())
		w.Header().Set("Cache-Control", "no-store")
		flows.mu.Lock()
		draft, found := flows.pending[input.State]
		match := ok && found && session.Ref != "" && draft.session == session.Ref
		if match {
			draft.timer.Stop()
			delete(flows.pending, input.State)
		}
		flows.mu.Unlock()
		if !match || !time.Now().Before(draft.expires) || input.Denied || !safeCredentialValue(input.Code) || len(input.Code) > 4096 {
			adminError(w, 400, "oauth_authorization_failed")
			return
		}
		refresher, err := oauth2git.NewRefresher(draft.config, r.oauthGitHTTPClient)
		if err != nil {
			adminError(w, 400, "oauth_authorization_failed")
			return
		}
		refresh, err := refresher.ExchangeCode(req.Context(), input.Code, draft.redirect, draft.verifier)
		if err != nil || !safeCredentialValue(refresh) {
			adminError(w, 400, "oauth_authorization_failed")
			return
		}
		select {
		case <-session.Revoked():
			adminError(w, 400, "oauth_authorization_failed")
			return
		default:
		}
		if !time.Now().Before(draft.expires) || !session.ExpiresAt.After(time.Now()) {
			adminError(w, 400, "oauth_authorization_failed")
			return
		}
		pair, _ := json.Marshal(map[string]string{"refresh_token": refresh, "client_secret": draft.config.ClientSecret})
		defer clear(pair)
		draft.input.Credential = string(pair)
		body, _ := json.Marshal(draft.input)
		defer clear(body)
		cloned := req.Clone(req.Context())
		cloned.Body = io.NopCloser(bytes.NewReader(body))
		r.createProvider(w, cloned)
	}
}
