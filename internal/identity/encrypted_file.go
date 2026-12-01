// 注意事项：本文件只能写密文；必须先在内存完成 Argon2id + AES-256-GCM，
// 再以 owner-only 权限创建新文件。认证失败不得返回部分私钥，禁止覆盖已有身份。
package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"

	"golang.org/x/crypto/argon2"
)

var (
	ErrInvalidEncryptedFile = errors.New("invalid encrypted device identity file")
	ErrDecryptionFailed     = errors.New("cannot unlock device identity: incorrect passphrase or modified file")
	ErrInvalidPassphrase    = errors.New("a nonempty passphrase is required for encrypted device storage")
	ErrInsecurePermissions  = errors.New("encrypted device identity file must be accessible only to its owner")
)

// The version fixes KDF parameters rather than trusting attacker-controlled
// memory/time fields. A future parameter change requires a new format version.
const (
	encryptedFileMagic          = "HUFUKEY\x01"
	saltSize                    = 16
	nonceSize                   = 12
	headerSize                  = len(encryptedFileMagic) + saltSize + nonceSize
	maxEncryptedFileSize        = 64 * 1024
	argonTime            uint32 = 3
	argonMemory          uint32 = 64 * 1024 // KiB (64 MiB)
	argonThreads         uint8  = 1
)

func deriveAEAD(passphrase, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(passphrase, salt, argonTime, argonMemory, argonThreads, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("initialize device encryption failed")
	}
	return cipher.NewGCM(block)
}

func saveEncryptedRecord(path string, passphrase, plaintext []byte) error {
	if len(passphrase) == 0 {
		return ErrInvalidPassphrase
	}
	if path == "" {
		return errors.New("encrypted device identity path is required")
	}
	if len(plaintext) > maxEncryptedFileSize-headerSize-16 {
		return ErrInvalidIdentity
	}
	header := make([]byte, headerSize)
	copy(header, encryptedFileMagic)
	if _, err := rand.Read(header[len(encryptedFileMagic):]); err != nil {
		return errors.New("generate device encryption randomness failed")
	}
	salt := header[len(encryptedFileMagic) : len(encryptedFileMagic)+saltSize]
	nonce := header[headerSize-nonceSize:]
	aead, err := deriveAEAD(passphrase, salt)
	if err != nil {
		return err
	}
	// Authenticate the version, random salt and nonce together with the payload.
	ciphertext := aead.Seal(header, nonce, plaintext, header)
	file, err := createOwnerOnlyFile(path)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	if err := checkOwnerOnlyFile(file); err != nil {
		return err
	}
	if _, err := file.Write(ciphertext); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}

// LoadEncryptedFile is an explicit alternative to LoadDevice. A wrong password,
// a modified file or insecure permissions always fails without key material.
func LoadEncryptedFile(path string, passphrase []byte) (*Device, error) {
	if len(passphrase) == 0 {
		return nil, ErrInvalidPassphrase
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrInvalidEncryptedFile
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := checkOwnerOnlyFile(file); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxEncryptedFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) < headerSize+16 || len(data) > maxEncryptedFileSize ||
		!bytes.Equal(data[:len(encryptedFileMagic)], []byte(encryptedFileMagic)) {
		return nil, ErrInvalidEncryptedFile
	}
	salt := data[len(encryptedFileMagic) : len(encryptedFileMagic)+saltSize]
	nonce := data[headerSize-nonceSize : headerSize]
	aead, err := deriveAEAD(passphrase, salt)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, data[headerSize:], data[:headerSize])
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	defer clear(plaintext)
	return unmarshalDevice(plaintext)
}
