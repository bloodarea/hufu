// Password verification accepts only bounded PHC Argon2id parameters and never logs inputs.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

var ErrPasswordHash = errors.New("invalid argon2id password hash")

// PasswordVerifier allows production composition and test implementations without importing storage.
type PasswordVerifier interface {
	VerifyPassword(context.Context, string, []byte) error
}
type Argon2idVerifier struct{}

func (Argon2idVerifier) VerifyPassword(ctx context.Context, encoded string, password []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(encoded) > 1024 || len(password) > 4096 {
		return ErrInvalidCredentials
	}
	p := strings.Split(encoded, "$")
	if len(p) != 6 || p[0] != "" || p[1] != "argon2id" || p[2] != "v=19" {
		return ErrPasswordHash
	}
	vals := strings.Split(p[3], ",")
	if len(vals) != 3 {
		return ErrPasswordHash
	}
	values := make([]uint64, 3)
	for i, prefix := range []string{"m=", "t=", "p="} {
		if !strings.HasPrefix(vals[i], prefix) {
			return ErrPasswordHash
		}
		v, e := strconv.ParseUint(strings.TrimPrefix(vals[i], prefix), 10, 32)
		if e != nil {
			return ErrPasswordHash
		}
		values[i] = v
	}
	m, t, threads := values[0], values[1], values[2]
	if m < 8*1024 || m > 256*1024 || t < 1 || t > 10 || threads < 1 || threads > 8 {
		return ErrPasswordHash
	}
	salt, e := base64.RawStdEncoding.Strict().DecodeString(p[4])
	if e != nil || len(salt) < 16 || len(salt) > 64 {
		return ErrPasswordHash
	}
	want, e := base64.RawStdEncoding.Strict().DecodeString(p[5])
	if e != nil || len(want) < 16 || len(want) > 64 {
		return ErrPasswordHash
	}
	got := argon2.IDKey(password, salt, uint32(t), uint32(m), uint8(threads), uint32(len(want)))
	defer clear(got)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrInvalidCredentials
	}
	return nil
}

// HashPassword uses a fresh random salt; no secret value or salt is hard-coded.
func HashPassword(password []byte) (string, error) {
	if len(password) == 0 || len(password) > 4096 {
		return "", ErrInvalidCredentials
	}
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return "", e
	}
	key := argon2.IDKey(password, salt, 3, 64*1024, 2, 32)
	defer clear(key)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=2$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}
