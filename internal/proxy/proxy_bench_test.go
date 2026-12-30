// Local benchmarks compare the forwarding layer (not authentication or TLS) with the same origin directly.
package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

var benchHeader http.Header

func BenchmarkHeaderClone(b *testing.B) {
	h := http.Header{"Accept": {"application/json"}, "Accept-Encoding": {"gzip"}, "User-Agent": {"pkg-client"}, "If-None-Match": {"etag"}, "Cache-Control": {"no-cache"}, "Via": {"v1", "v2"}, "Accept-Language": {"en"}, "Range": {"bytes=0-1023"}}
	b.ReportAllocs()
	for b.Loop() {
		benchHeader = cloneHeader(h)
	}
}
func BenchmarkForwardLocal(b *testing.B) {
	payload := bytes.Repeat([]byte("x"), 64<<10)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer origin.Close()
	p, err := New(Config{BaseURL: origin.URL, AllowPrivateNetwork: true})
	if err != nil {
		b.Fatal(err)
	}
	defer p.CloseIdleConnections()
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.ServeHTTP(w, r.WithContext(ContextWithDeviceID(r.Context(), "bench-device")))
	}))
	defer edge.Close()
	for _, tc := range []struct{ name, url string }{{"direct", origin.URL}, {"proxy", edge.URL}} {
		b.Run(tc.name, func(b *testing.B) {
			client := &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8}}
			defer client.CloseIdleConnections()
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					res, err := client.Get(tc.url)
					if err != nil {
						b.Error(err)
						return
					}
					n, err := io.Copy(io.Discard, res.Body)
					res.Body.Close()
					if err != nil || res.StatusCode != 200 || n != int64(len(payload)) {
						b.Errorf("code=%d n=%d err=%v", res.StatusCode, n, err)
						return
					}
				}
			})
		})
	}
}
