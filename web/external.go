//go:build hufu_external_web

package web

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Resources are deliberately not embedded in this packaging mode. The
// install directory, never the process working directory or a request path,
// determines the resource root. os.Root prevents traversal through symlinks.
type directoryBundle struct{ path string }

func (b directoryBundle) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) || (name != "." && name != "index.html" && name != "assets" && !strings.HasPrefix(name, "assets/")) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	root, err := os.OpenRoot(b.path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(name)
}
func executableBundle() directoryBundle {
	exe, err := os.Executable()
	if err != nil {
		return directoryBundle{}
	}
	return directoryBundle{path: filepath.Join(filepath.Dir(exe), "resources", "web")}
}

var Assets fs.FS = executableBundle()

func FS() fs.FS { return Assets }

func validateBundle(bundle fs.FS) error {
	for _, name := range []string{"index.html", "assets/app.js", "assets/api.js", "assets/app.css", "assets/layout.js", "assets/resource-picker.js", "assets/hufu-mark.svg"} {
		st, err := fs.Stat(bundle, name)
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return fmt.Errorf("%w: %s", ErrExternalAssets, name)
		}
	}
	return nil
}
func ValidateRuntimeAssets() error { return validateBundle(Assets) }
