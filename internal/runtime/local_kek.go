// A deployment without an explicit key source gets an owner-only key file inside
// its data directory instead of a TTY prompt.
//
// The file is 32 raw random bytes, created once and never rewritten. It is the
// weakest link in the chain, so the permission policy is enforced on the same
// handle used to write it: a platform that cannot restrict the file (for example
// a naive POSIX umask or an inherited Windows ACL) fails the start rather than
// storing a KEK anyone can read. Rotation keeps the previous file under its
// version name, so an interrupted migration can always be retried.
package runtime

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
)

// localKEKFileName is the per-version file name; version 1 is the default.
func localKEKFileNameFor(version uint32) string { return fmt.Sprintf("kek-v%d.bin", version) }

const localKEKFileName = "kek-v1.bin"

// ensureLocalKEKFile creates the file with owner-only permissions when it does
// not exist and reports the path actually used. An existing file of the wrong
// size or with widened permissions is an error, never a silent regeneration:
// replacing it would make already-encrypted rows unreadable.
func ensureLocalKEKFile(path string, version uint32) (string, error) {
	if version > 1 {
		// A rotated version must already exist: it is written by `hufud kek
		// rotate` or supplied with HUFU_KEK_FILE. Inventing a fresh random key
		// here would leave the database holding ciphertext nobody can open.
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() {
				return "", errors.New("runtime: the local KEK path must be a regular file")
			}
			if err := checkLocalKEKFile(path); err != nil {
				return "", errors.New("runtime: the local KEK file is unreadable or has widened permissions")
			}
			return path, nil
		}
		return "", fmt.Errorf("runtime: KEK version %d requires its key file %s; create it and restart", version, filepath.Base(path))
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("runtime: the local KEK path must be a regular file")
		}
		if err := checkLocalKEKFile(path); err != nil {
			return "", errors.New("runtime: the local KEK file is unreadable or has widened permissions")
		}
		return path, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("runtime: cannot inspect the local KEK file")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", errors.New("runtime: cannot create the KEK directory")
	}
	if err := createLocalKEKFile(path); err != nil {
		return "", err
	}
	return path, nil
}

// createLocalKEKFile publishes a new key without overwriting an existing version.
func createLocalKEKFile(path string) error {
	key := make([]byte, secret.KEKSize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return errors.New("runtime: cannot generate the local KEK")
	}
	file, err := identity.CreateOwnerOnlyFile(path)
	if err != nil {
		return fmt.Errorf("runtime: cannot create an owner-only KEK file: %w", err)
	}
	_, writeErr := file.Write(key)
	err = errors.Join(writeErr, file.Sync(), file.Close())
	if err != nil {
		_ = os.Remove(path)
		return errors.New("runtime: cannot persist the local KEK file")
	}
	// Re-open and verify through the same permission check the reader uses.
	if err := checkLocalKEKFile(path); err != nil {
		_ = os.Remove(path)
		return errors.New("runtime: the created KEK file does not satisfy the owner-only policy")
	}
	return nil
}

func checkLocalKEKFile(path string) error {
	key, err := readProtectedFile(path, secret.KEKSize)
	clear(key)
	return err
}
