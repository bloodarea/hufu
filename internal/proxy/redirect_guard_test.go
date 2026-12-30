// Redirect guard tests cover hop checks and credential stripping.
package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGuardedDownloadChecksEachHopAndStripsCredentials(t *testing.T) {
	const signature = "fixture-signed-value"
	var reached atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		for _, name := range []string{"Authorization", "Cookie", "Referer", "X-Fixture-Secret"} {
			if r.Header.Get(name) != "" {
				t.Errorf("unexpected %s on delivery origin", name)
			}
		}
		switch r.URL.Path {
		case "/delivery":
			http.Redirect(w, r, "/bytes?signature="+signature, http.StatusFound)
		case "/bytes":
			w.Header().Set("Location", "/private?signature="+signature)
			w.Header().Set("Content-Location", "/private?signature="+signature)
			_, _ = io.WriteString(w, "model bytes")
		default:
			http.NotFound(w, r)
		}
	}))
	defer cdn.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("source is missing its configured credential")
		}
		http.Redirect(w, r, cdn.URL+"/delivery", http.StatusFound)
	}))
	defer source.Close()
	for _, allowBytes := range []bool{true, false} {
		reached.Store(0)
		p, err := New(Config{
			BaseURL: source.URL, AllowPrivateNetwork: true, RedirectAllowlist: []string{cdn.URL},
			HideUpstreamLocation: true, ExtraHeaders: http.Header{"X-Fixture-Secret": {"fixture-secret"}},
			RedirectGuard: func(from, to *url.URL) bool {
				return to.Path == "/delivery" || allowBytes && to.Path == "/bytes"
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		r := newRequest(http.MethodGet, "/resolve", "device-a", nil)
		r.Header.Set("Authorization", "Bearer fixture")
		r.Header.Set("Cookie", "session=fixture")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		p.CloseIdleConnections()
		if got := w.Header().Get("Location"); got != "" || w.Header().Get("Content-Location") != "" || strings.Contains(w.Body.String(), signature) {
			t.Fatal("delivery URL exposed in downstream response")
		}
		if allowBytes && (w.Code != http.StatusOK || w.Body.String() != "model bytes" || reached.Load() != 2) {
			t.Fatalf("approved chain failed: status=%d calls=%d", w.Code, reached.Load())
		}
		if !allowBytes && (w.Code != http.StatusBadGateway || reached.Load() != 1) {
			t.Fatalf("unapproved hop not blocked: status=%d calls=%d", w.Code, reached.Load())
		}
	}
}
