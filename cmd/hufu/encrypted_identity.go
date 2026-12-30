// Headless clients may explicitly select an encrypted identity. This path never
// falls back to plaintext or replaces an identity that could not be unlocked.
package main

import (
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/bloodarea/hufu/internal/identity"
)

func (c *clientConfig) usesEncryptedIdentity() bool {
	return c.identityFile != "" || c.passphraseFile != ""
}

func (c *clientConfig) encryptedDevice(create bool) (*identity.Device, error) {
	if c.identityFile == "" || c.passphraseFile == "" {
		return nil, errors.New("encrypted identity requires both --identity-file and --identity-passphrase-file")
	}
	raw, err := readIdentityPassphrase(c.passphraseFile)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	passphrase := bytes.TrimSuffix(raw, []byte("\n"))
	if len(passphrase) != len(raw) {
		passphrase = bytes.TrimSuffix(passphrase, []byte("\r"))
	}
	if len(passphrase) == 0 {
		return nil, identity.ErrInvalidPassphrase
	}
	device, err := identity.LoadEncryptedFile(c.identityFile, passphrase)
	if err == nil {
		return device, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		switch {
		case errors.Is(err, identity.ErrDecryptionFailed), errors.Is(err, identity.ErrInsecurePermissions):
			return nil, err
		default:
			return nil, errors.New("cannot load encrypted client identity")
		}
	}
	if !create {
		return nil, identity.ErrNotFound
	}
	device, err = identity.GenerateDevice(clientIdentityAccount, identity.DefaultCertificateValidity)
	if err != nil {
		return nil, errors.New("cannot generate device identity")
	}
	// The paired CLI flags are the operator's explicit selection. There is no
	// fallback from an existing keyring identity into this separately named file.
	_, err = identity.SaveDevice(nil, clientIdentityAccount, device, &identity.EncryptedFileOptions{
		Confirmed: true, Path: c.identityFile, Passphrase: passphrase,
	})
	if err != nil {
		return nil, errors.New("cannot create encrypted client identity (will not overwrite an existing file)")
	}
	return device, nil
}

func readIdentityPassphrase(path string) ([]byte, error) {
	const maxSize = 4096
	message := errors.New("identity passphrase must be in an owner-only regular file of at most 4096 bytes")
	expected, err := os.Lstat(path)
	if err != nil || !expected.Mode().IsRegular() {
		return nil, message
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, message
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(expected, opened) || identity.CheckOwnerOnlyFile(f) != nil {
		return nil, message
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(raw) > maxSize {
		clear(raw)
		return nil, message
	}
	return raw, nil
}
