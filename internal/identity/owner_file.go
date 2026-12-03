// Reuse the identity file permission policy for server-owned secret artifacts.
package identity

import "os"

// CreateOwnerOnlyFile creates a new regular file with owner-only permissions.
func CreateOwnerOnlyFile(path string) (*os.File, error) { return createOwnerOnlyFile(path) }

// CheckOwnerOnlyFile checks permissions on the open file handle.
func CheckOwnerOnlyFile(file *os.File) error { return checkOwnerOnlyFile(file) }
