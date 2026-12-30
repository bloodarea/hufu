//go:build windows

// path_windows.go rejects reparse points, including directory junctions.
package update

import (
	"golang.org/x/sys/windows"
	"os"
)

func isReparse(p string, fi os.FileInfo) bool {
	if fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	s, e := windows.UTF16PtrFromString(p)
	if e != nil {
		return true
	}
	a, e := windows.GetFileAttributes(s)
	return e != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
