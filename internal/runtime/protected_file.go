// Automatic server artifacts use owner-only files and publish complete records.
package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/bloodarea/hufu/internal/identity"
)

func readProtectedFile(path string, maxSize int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, identity.ErrInsecurePermissions
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, identity.ErrInsecurePermissions
	}
	if err := identity.CheckOwnerOnlyFile(file); err != nil {
		return nil, err
	}
	payload, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil || int64(len(payload)) > maxSize {
		clear(payload)
		return nil, errors.New("runtime: cannot read protected artifact")
	}
	return payload, nil
}

func publishProtectedFile(path string, payload []byte, replace bool) error {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".hufu-"+hex.EncodeToString(suffix[:]))
	file, err := identity.CreateOwnerOnlyFile(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	_, writeErr := file.Write(payload)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if replace {
		return os.Rename(tmp, path)
	}
	return os.Link(tmp, path)
}
