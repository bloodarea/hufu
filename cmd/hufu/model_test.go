// Model download tests cover streaming, cleanup and size/hash validation.
package main

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type modelFixture func(context.Context, string, *http.Request) (*http.Response, error)

func (f modelFixture) Forward(ctx context.Context, provider string, req *http.Request) (*http.Response, error) {
	return f(ctx, provider, req)
}

func TestModelDownloadStreamsAndDoesNotOverwrite(t *testing.T) {
	out := filepath.Join(t.TempDir(), "model.bin")
	const payload = "model fixture"
	f := modelFixture(func(_ context.Context, provider string, req *http.Request) (*http.Response, error) {
		if provider != "models" || req.Method != "GET" || req.URL.RequestURI() != "/org/repo/resolve/main/model.bin" || req.Header.Get("Authorization") != "" {
			t.Fatal("not an anonymous tunnel GET for the selected provider and file")
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(payload)), Body: io.NopCloser(strings.NewReader(payload))}, nil
	})
	n, err := downloadModel(t.Context(), f, "models", "/org/repo/resolve/main/model.bin", out)
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("download: %d %v", n, err)
	}
	info, err := os.Stat(out)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		t.Fatal("output file is missing or isn't owner-only")
	}
	if _, err := downloadModel(t.Context(), f, "models", "/org/repo/resolve/main/model.bin", out); err == nil {
		t.Fatal("download overwrote an existing file")
	}
	if actual, err := os.ReadFile(out); err != nil || string(actual) != payload {
		t.Fatal("unexpected model contents")
	}
}

func TestModelDownloadRemovesIncompleteFiles(t *testing.T) {
	for _, status := range []int{200, 403} {
		out := filepath.Join(t.TempDir(), "model.bin")
		f := modelFixture(func(_ context.Context, _ string, _ *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, ContentLength: 100, Body: io.NopCloser(strings.NewReader("synthetic-upstream-body"))}, nil
		})
		_, err := downloadModel(t.Context(), f, "models", "/repo/model", out)
		if err == nil || strings.Contains(err.Error(), "synthetic-upstream-body") {
			t.Fatal("expected a redacted error")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("partial file was not removed")
		}
	}
}

func TestModelDownloadValidatesStreamingSizeAndSHA256(t *testing.T) {
	const payload = "model fixture"
	valid := sha256.Sum256([]byte(payload))
	invalid := sha256.Sum256([]byte("different content"))
	for _, c := range []struct {
		name           string
		size, declared int64
		digest         []byte
		pass           bool
	}{
		{"unknown content length", int64(len(payload)), -1, valid[:], true},
		{"oversize without content length", 4, -1, nil, false},
		{"undersize without content length", 999, -1, nil, false},
		{"conflicting content length", 4, int64(len(payload)), nil, false},
		{"same size incorrect content", int64(len(payload)), -1, invalid[:], false},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "model.bin")
			f := modelFixture(func(_ context.Context, _ string, _ *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, ContentLength: c.declared, Body: io.NopCloser(strings.NewReader(payload))}, nil
			})
			n, err := downloadModelVerified(t.Context(), f, "models", "/org/repo/resolve/main/model.bin", out, modelVerification{size: c.size, digest: c.digest})
			if c.pass {
				if err != nil || n != int64(len(payload)) {
					t.Fatalf("download: %d %v", n, err)
				}
			} else if _, stat := os.Stat(out); err == nil || !os.IsNotExist(stat) {
				t.Fatal("unverified download was kept")
			}
		})
	}
}
