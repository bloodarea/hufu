// 注意事项：仅供测试使用；RSA 私钥每次运行时动态生成，禁止硬编码真实 GitHub App 凭据。
package testutil

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
)

// GitHubAppRSAKey is a dynamically generated test-only RSA signing key. The PEM
// bytes exist only in memory unless a caller deliberately writes them to t.TempDir.
type GitHubAppRSAKey struct {
	Signer *rsa.PrivateKey
	PEM    []byte
}

// NewGitHubAppRSAKey creates a test-only RSA key pair and PKCS#1 PEM encoding.
// A nil random source uses crypto/rand.Reader. Never use it for real credentials.
func NewGitHubAppRSAKey(random io.Reader) (*GitHubAppRSAKey, error) {
	if random == nil {
		random = rand.Reader
	}
	key, err := rsa.GenerateKey(random, 2048)
	if err != nil {
		return nil, err
	}
	if err := key.Validate(); err != nil {
		return nil, errors.New("testutil: generated RSA test key is invalid")
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	return &GitHubAppRSAKey{Signer: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})}, nil
}

// NewTestGitHubAppRSAKey is a convenience alias using crypto/rand.Reader.
func NewTestGitHubAppRSAKey() (*GitHubAppRSAKey, error) { return NewGitHubAppRSAKey(nil) }
