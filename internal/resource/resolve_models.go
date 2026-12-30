// Model resource resolution validates model download paths for supported drivers.
package resource

import (
	"net/url"
	"strings"
)

// ModelDownload is the read-only action shared by model registry drivers.
const ModelDownload Action = "model:download"

func IsModelDriver(driver string) bool {
	return driver == "huggingface" || driver == "modelscope"
}

// ModelDownloadPath constructs a canonical, repository-scoped download target.
func ModelDownloadPath(driver, repo, revision, file string) (string, error) {
	prefix := "/"
	switch driver {
	case "huggingface":
	case "modelscope":
		prefix = "/models/"
	default:
		return "", ErrUnsupportedKind
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || !modelSegment(owner, false) || !modelSegment(name, false) || !modelSegment(revision, false) || len(prefix)+len(repo)+len(revision)+len(file)+10 > maxInputBytes {
		return "", ErrInvalidPath
	}
	for _, part := range strings.Split(file, "/") {
		if !modelSegment(part, true) {
			return "", ErrInvalidPath
		}
	}
	return prefix + repo + "/resolve/" + revision + "/" + file, nil
}

func modelSegment(s string, file bool) bool {
	if s == "" || s == "." || s == ".." || (!file && (s[0] == '.' || s[0] == '-')) || (file && s[0] == '-') {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func resolveModel(driver, method, path, query string) (Resource, Action, error) {
	if query != "" {
		return "", "", ErrInvalidQuery
	}
	if method != "GET" && method != "HEAD" {
		return "", "", ErrUnsupportedMethod
	}
	if len(path) > maxInputBytes {
		return "", "", ErrInvalidPath
	}
	prefix := "/"
	if driver == "modelscope" {
		prefix = "/models/"
	}
	rest, ok := strings.CutPrefix(path, prefix)
	parts := strings.SplitN(rest, "/", 5)
	if !ok || len(parts) != 5 || parts[2] != "resolve" {
		return "", "", ErrInvalidPath
	}
	repo := parts[0] + "/" + parts[1]
	canonical, err := ModelDownloadPath(driver, repo, parts[3], parts[4])
	if err != nil || canonical != path {
		return "", "", ErrInvalidPath
	}
	return Resource(repo), ModelDownload, nil
}

// ModelPublicOrigin returns the official origin, independent of user input.
func ModelPublicOrigin(driver string) string {
	switch driver {
	case "huggingface":
		return "https://huggingface.co"
	case "modelscope":
		return "https://www.modelscope.cn"
	}
	return ""
}

// HuggingFaceModelCDN names the exact HTTPS hosts accepted for Hub file data.
func HuggingFaceModelCDN(host string) bool {
	switch host {
	case "us.aws.cdn.hf.co", "eu.aws.cdn.hf.co", "cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co", "cas-bridge.xethub.hf.co":
		return true
	}
	return false
}

// HuggingFaceModelCacheTarget permits the exact file at a resolved commit,
// with only the optional content etag used by the official Hub.
func HuggingFaceModelCacheTarget(repo, expectedFile string, to *url.URL) bool {
	if to == nil || to.ForceQuery || strings.Contains(to.EscapedPath(), "%") {
		return false
	}
	suffix, ok := strings.CutPrefix(to.Path, "/api/resolve-cache/models/"+repo+"/")
	if !ok {
		return false
	}
	commit, file, ok := strings.Cut(suffix, "/")
	if !ok || file != expectedFile || (len(commit) != 40 && len(commit) != 64) {
		return false
	}
	if !isLowerHex(commit) {
		return false
	}
	if to.RawQuery == "" {
		return true
	}
	// HF cache URLs can carry only an optional quoted content hash.
	query, err := url.ParseQuery(to.RawQuery)
	if err != nil || len(query) != 1 || len(query["etag"]) != 1 {
		return false
	}
	etag := query["etag"][0]
	if (len(etag) != 42 && len(etag) != 66) || etag[0] != '"' || etag[len(etag)-1] != '"' {
		return false
	}
	return isLowerHex(etag[1 : len(etag)-1])
}

func isLowerHex(value string) bool {
	for _, r := range value {
		if !(r >= 'a' && r <= 'f' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
