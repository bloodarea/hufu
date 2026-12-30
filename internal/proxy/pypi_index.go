// Index metadata links can point at the same private provider by absolute URL.
// Keep those fetches in Hufu without touching public, cross-origin CDN links.
package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/bloodarea/hufu/internal/resource"
	"golang.org/x/net/html"
)

const maxPyPIIndexMetadata = 8 << 20

func pypiIndexMedia(contentType string) string {
	media, _, _ := mime.ParseMediaType(contentType)
	switch media {
	case "text/html", "application/vnd.pypi.simple.v1+html", "application/vnd.pypi.simple.v1+json":
		return media
	}
	return ""
}

func pypiManagedLink(href string, page *url.URL, basePath string, project resource.Resource) (string, bool) {
	// Permit the isolated loopback fixture but never map an insecure remote origin.
	if page.Scheme != "https" {
		ip := net.ParseIP(page.Hostname())
		if page.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return "", false
		}
	}
	link, err := url.Parse(href)
	if err != nil || link.User != nil || link.Opaque != "" {
		return "", false
	}
	target := page.ResolveReference(link)
	if !sameOrigin(page, target) || target.ForceQuery || target.RawQuery != "" || target.EscapedPath() != target.Path {
		return "", false
	}
	path, ok := strings.CutPrefix(target.Path, basePath)
	if !ok || !(strings.HasPrefix(path, "/packages/") || strings.HasPrefix(path, "/simple/")) {
		return "", false
	}
	if pieces := strings.Split(strings.TrimPrefix(path, "/"), "/"); pieces[0] == "simple" && len(pieces) != 3 {
		return "", false
	}
	got, action, err := resource.ResolveDriver("registry", "pypi", http.MethodGet, path, "")
	if err != nil || action != resource.PyPIFetch || got != project {
		return "", false
	}
	rewrite := url.URL{Path: "../../" + strings.TrimPrefix(path, "/"), Fragment: target.Fragment, RawFragment: target.RawFragment}
	return rewrite.String(), true
}

func rewritePyPIIndex(data []byte, media string, page *url.URL, basePath string, project resource.Resource) ([]byte, error) {
	rewrite := func(s string) (string, bool) { return pypiManagedLink(s, page, basePath, project) }
	if media == "application/vnd.pypi.simple.v1+json" {
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, err
		}
		var files []map[string]json.RawMessage
		if err := json.Unmarshal(doc["files"], &files); err != nil {
			return nil, err
		}
		changed := false
		for _, file := range files {
			var href string
			if json.Unmarshal(file["url"], &href) != nil {
				continue
			}
			if next, ok := rewrite(href); ok {
				file["url"], _ = json.Marshal(next)
				changed = changed || href != next
			}
		}
		if !changed {
			return data, nil
		}
		doc["files"], _ = json.Marshal(files)
		return json.Marshal(doc)
	}
	z := html.NewTokenizer(bytes.NewReader(data))
	var out strings.Builder
	for {
		switch z.Next() {
		case html.ErrorToken:
			if z.Err() == io.EOF {
				return []byte(out.String()), nil
			}
			return nil, z.Err()
		case html.StartTagToken, html.SelfClosingTagToken:
			raw := append([]byte(nil), z.Raw()...)
			token := z.Token()
			if token.Data == "base" {
				// Pip does not use arbitrary HTML base metadata.
				continue
			}
			if token.Data == "a" && len(token.Attr) != 0 {
				count := 0
				for i := range token.Attr {
					if token.Attr[i].Key == "href" {
						count++
					}
				}
				if count == 1 {
					for i := range token.Attr {
						if token.Attr[i].Key == "href" {
							if next, ok := rewrite(token.Attr[i].Val); ok {
								token.Attr[i].Val = next
								raw = []byte(token.String())
							}
						}
					}
				}
			}
			out.Write(raw)
			continue
		}
		out.Write(z.Raw())
	}
}
