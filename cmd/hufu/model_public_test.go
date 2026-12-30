// Public model download tests cover streaming, redirect boundaries and CLI separation.
package main

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type modelTestTransport func(*http.Request) (*http.Response, error)

func (f modelTestTransport) RoundTrip(q *http.Request) (*http.Response, error) { return f(q) }

func TestPublicModelDownloadStreamsAnonymousOfficialCDN(t *testing.T) {
	const data = "public weights fixture"
	p := publicModelForwarder{driver: "huggingface", repo: "org/model", file: "data/weights.bin"}
	calls := 0
	p.transport = modelTestTransport(func(q *http.Request) (*http.Response, error) {
		calls++
		if q.Header.Get("Referer") != "" || q.Header.Get("Authorization") != "" || q.Header.Get("Cookie") != "" {
			t.Fatal("public download leaked a request header")
		}
		r := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(data)), ContentLength: int64(len(data))}
		if calls == 1 {
			if q.URL.String() != "https://huggingface.co/org/model/resolve/main/data/weights.bin" {
				t.Fatalf("unexpected source: %s", q.URL.Path)
			}
			r.StatusCode = 302
			r.Header.Set("Location", "https://cas-bridge.xethub.hf.co/opaque/path?temporary=fixture")
		} else if q.URL.Host != "cas-bridge.xethub.hf.co" {
			t.Fatalf("unexpected CDN: %s", q.URL.Host)
		}
		return r, nil
	})
	out := filepath.Join(t.TempDir(), "out.bin")
	n, err := downloadModel(t.Context(), p, "", "/org/model/resolve/main/data/weights.bin", out)
	got, readErr := os.ReadFile(out)
	if err != nil || readErr != nil || n != int64(len(data)) || string(got) != data || calls != 2 {
		t.Fatalf("public file did not stream: %v %v", err, readErr)
	}
}

func TestPublicModelRedirectExactFileAndTrustedHost(t *testing.T) {
	const origin = "https://huggingface.co"
	p := publicModelForwarder{driver: "huggingface", repo: "org/model", file: "weights.bin"}
	parse := func(raw string) *url.URL {
		u, e := url.Parse(raw)
		if e != nil {
			t.Fatal(e)
		}
		return u
	}
	from := parse(origin + "/org/model/resolve/main/weights.bin")
	commit := strings.Repeat("a", 40)
	for _, tc := range []struct {
		target string
		allow  bool
	}{
		{origin + "/api/resolve-cache/models/org/model/" + commit + "/weights.bin", true},
		{origin + "/api/resolve-cache/models/org/model/" + commit + "/weights.bin?etag=%22" + commit + "%22", true},
		{origin + "/api/resolve-cache/models/org/model/" + commit + "/weights.bin?token=secret", false},
		{origin + "/api/resolve-cache/models/org/model/" + commit + "/other.bin", false},
		{origin + "/api/resolve-cache/models/another/model/" + commit + "/weights.bin", false},
		{origin + "/org/model/resolve/main/weights.bin?token=x", false},
		{"https://cdn-lfs.hf.co./foo", false},
		{"https://cdn-lfs.hf.co.evil.test/foo", false},
		{"http://cdn-lfs.hf.co/foo", false},
		{"https://user@cdn-lfs.hf.co/foo", false},
		{"https://cdn-lfs.hf.co:443/foo", false},
		{"https://cdn-lfs.hf.co/foo", true},
	} {
		if got := p.allowPublicRedirect(from, parse(tc.target), origin); got != tc.allow {
			t.Errorf("%s allow=%v want %v", tc.target, got, tc.allow)
		}
	}
	if p.allowPublicRedirect(parse("https://cdn-lfs.hf.co/foo"), parse("https://cdn-lfs.hf.co/bar"), origin) {
		t.Fatal("allowed CDN redirect chain")
	}
	const ms = "https://www.modelscope.cn"
	m := publicModelForwarder{driver: "modelscope", repo: "org/model", file: "weights.bin"}
	if m.allowPublicRedirect(parse(ms+"/models/org/model/resolve/master/weights.bin"), parse("https://cdn-lfs.hf.co/file"), ms) {
		t.Fatal("ModelScope redirect escaped fixed origin")
	}
}

func TestPublicModelCLISeparatesManagedProvider(t *testing.T) {
	c := newModelCommand(&clientConfig{})
	c.SetArgs([]string{"download", "--public-direct", "--provider", "fixture", "--driver", "huggingface", "--repo", "org/model", "--file", "weights.bin", "--out", "unused"})
	if err := c.Execute(); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("wrong error: %v", err)
	}
}
