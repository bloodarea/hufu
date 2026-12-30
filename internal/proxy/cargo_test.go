// Cargo proxy tests cover fixed origins, archive isolation and credential stripping.
package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type cargoTransport func(*http.Request) (*http.Response, error)

func (f cargoTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCargoPublicArchiveFixedOriginAndCredentialIsolation(t *testing.T) {
	for _, tc := range []struct {
		base, path, host string
		credential       bool
	}{
		{"https://index.crates.io", "/se/rd/serde", "index.crates.io", true},
		{"https://index.crates.io", "/crates/serde/serde-1.0.0.crate", "static.crates.io", false},
		{"https://registry.example", "/crates/serde/serde-1.0.0.crate", "registry.example", true},
	} {
		p, err := New(Config{BaseURL: tc.base, CargoPublicArchives: true})
		if err != nil {
			t.Fatal(err)
		}
		hit := false
		p.client.Transport = cargoTransport(func(r *http.Request) (*http.Response, error) {
			hit = true
			if r.URL.Host != tc.host || r.URL.Path != tc.path || (r.Header.Get("Authorization") != "") != tc.credential || (!tc.credential && len(r.Header) != 0) {
				t.Fatal("unexpected archive destination or headers")
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}, nil
		})
		req := newRequest("GET", tc.path, "device", nil)
		req.Header.Set("Authorization", "fixture")
		req.Header.Set("Cookie", "fixture")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if !hit || w.Code != 200 {
			t.Fatalf("fixture not reached: status %d", w.Code)
		}
	}
}
