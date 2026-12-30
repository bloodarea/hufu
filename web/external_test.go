//go:build hufu_external_web

package web

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestExternalDirectoryBundle(t *testing.T) {
	root := t.TempDir()
	b := directoryBundle{path: root}
	if !errors.Is(validateBundle(b), ErrExternalAssets) {
		t.Fatal("missing resources must fail")
	}
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"index.html", "assets/app.js", "assets/api.js", "assets/app.css", "assets/layout.js", "assets/resource-picker.js", "assets/hufu-mark.svg", "secret.txt"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte("first"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateBundle(b); err != nil {
		t.Fatal(err)
	}
	if data, err := fs.ReadFile(b, "assets/app.css"); err != nil || string(data) != "first" {
		t.Fatalf("initial read: %q %v", data, err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "app.css"), []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := fs.ReadFile(b, "assets/app.css"); err != nil || string(data) != "second" {
		t.Fatalf("not loaded from disk: %q %v", data, err)
	}
	for _, name := range []string{"secret.txt", "../secret.txt", "assets/../secret.txt"} {
		if _, err := fs.ReadFile(b, name); err == nil {
			t.Fatalf("unexpected access to %s", name)
		}
	}
}
