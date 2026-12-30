// Public model downloads never consult stored provider credentials. Only the
// selected official origin may initiate a download or choose a CDN endpoint.
package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/bloodarea/hufu/internal/resource"
)

type publicModelForwarder struct {
	driver, repo, file string
	transport          http.RoundTripper // test only; nil uses the standard HTTPS transport
}

func (p publicModelForwarder) Forward(ctx context.Context, _ string, in *http.Request) (*http.Response, error) {
	origin := resource.ModelPublicOrigin(p.driver)
	if origin == "" || in == nil || in.URL == nil || in.Method != http.MethodGet || !strings.HasPrefix(in.URL.Path, "/") {
		return nil, errors.New("invalid public model download")
	}
	prefix := "/" + p.repo + "/resolve/"
	if p.driver == "modelscope" {
		prefix = "/models" + prefix
	}
	rest, prefixed := strings.CutPrefix(in.URL.Path, prefix)
	revision, file, fileFound := strings.Cut(rest, "/")
	canonical, err := resource.ModelDownloadPath(p.driver, p.repo, revision, p.file)
	if err != nil || !prefixed || !fileFound || file != p.file || in.URL.EscapedPath() != canonical || in.URL.RawQuery != "" || in.URL.ForceQuery {
		return nil, errors.New("invalid public model file")
	}
	src, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+in.URL.EscapedPath(), nil)
	if err != nil {
		return nil, errors.New("invalid public model address")
	}
	// Intentionally do not inherit any request headers, cookies or credentials.
	src.Header.Set("Accept-Encoding", "identity")
	client := &http.Client{Transport: p.transport, CheckRedirect: func(req *http.Request, previous []*http.Request) error {
		if len(previous) >= 5 || !p.allowPublicRedirect(previous[len(previous)-1].URL, req.URL, origin) {
			return errors.New("public model redirect outside allowed endpoints")
		}
		req.Header.Del("Referer")
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		return nil
	}}
	return client.Do(src)
}

func (p publicModelForwarder) allowPublicRedirect(from, to *url.URL, origin string) bool {
	if from == nil || to == nil || to.Scheme != "https" || to.User != nil || to.Opaque != "" || to.Fragment != "" || to.Port() != "" {
		return false
	}
	if origin != from.Scheme+"://"+from.Host {
		return false // a CDN cannot redirect onward, including to another CDN
	}
	if origin != "https://"+to.Host {
		return p.driver == "huggingface" && resource.HuggingFaceModelCDN(to.Host)
	}
	if to.ForceQuery || strings.Contains(to.EscapedPath(), "%") {
		return false
	}
	if to.Path == from.Path && to.RawQuery == "" {
		return true
	}
	if p.driver != "huggingface" {
		return false
	}
	return resource.HuggingFaceModelCacheTarget(p.repo, p.file, to)
}
