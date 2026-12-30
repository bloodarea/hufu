// Bitbucket OAuth tests cover client authentication over HTTP Basic.
package oauth2git_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/provider/oauth2git"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (fn transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestBitbucketCloudOAuthUsesBasicClientAuthentication(t *testing.T) {
	const endpoint = "https://bitbucket.org/site/oauth2/access_token"
	f, err := oauth2git.NewRefresher(oauth2git.Config{TokenURL: endpoint, ClientID: "fixture-id", ClientSecret: "fixture-secret", Scopes: []string{"repository"}}, &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != endpoint {
			t.Fatal("unexpected token endpoint")
		}
		if user, secret, ok := r.BasicAuth(); !ok || user != "fixture-id" || secret != "fixture-secret" {
			t.Fatal("Bitbucket must use client Basic auth")
		}
		if err := r.ParseForm(); err != nil || r.Form.Has("client_id") || r.Form.Has("client_secret") || r.Form.Has("scope") || r.Form.Get("grant_type") != "refresh_token" {
			t.Fatal("unexpected Bitbucket refresh form")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"fixture-access","refresh_token":"fixture-next","expires_in":300}`))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.AccessToken(context.Background(), "fixture-refresh")
	if err != nil || result.RotatedRefresh != "fixture-next" {
		t.Fatal("Bitbucket grant failed")
	}
	for _, raw := range []string{"https://bitbucket.org.evil.test/site/oauth2/access_token", "https://bitbucket.org/site/oauth2/access_token-extra", "https://bitbucket.org:444/site/oauth2/access_token"} {
		if oauth2git.IsBitbucketCloud(raw) {
			t.Fatal("lookalike received Bitbucket-specific configuration")
		}
	}
}
