// Connectivity probe tests cover redirect, secret and private-address handling.
package proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type probeTestTransport func(*http.Request) (*http.Response, error)

func (fn probeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestConnectivityHeadDoesNotSendSecretsOrFollowRedirect(t *testing.T) {
	const target = "https://git.example.invalid/tenant"
	hits := 0
	mock := probeTestTransport(func(req *http.Request) (*http.Response, error) {
		hits++
		if req.URL.String() != target || req.Method != http.MethodHead || len(req.Header) != 0 || req.Body != nil {
			t.Fatal("probe is not a clean anonymous HEAD")
		}
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://elsewhere.invalid/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	got := probeHead(t.Context(), mock, target)
	if hits != 1 || got.Outcome != "reached" || got.HTTPStatus != 302 {
		t.Fatalf("probe has invalid outcome: %+v (%d requests)", got, hits)
	}
}
func TestProbeHTTPSRejectsInsecureAndPrivateAddresses(t *testing.T) {
	for raw, want := range map[string]string{
		"http://127.0.0.1:1": "invalid", "https://127.0.0.1:1": "private_address",
		"https://user:secret@some.example.invalid": "invalid",
	} {
		if got := ProbeHTTPS(context.Background(), raw); got.Outcome != want || got.HTTPStatus != 0 {
			t.Fatalf("probe result=%+v, want %q", got, want)
		}
	}
}
