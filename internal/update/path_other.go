//go:build !windows

// path_other.go provides the portable test implementation of link rejection.
package update

import "os"

func isReparse(_ string, fi os.FileInfo) bool { return fi.Mode()&os.ModeSymlink != 0 }
