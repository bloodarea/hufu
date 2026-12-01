// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；App 私钥仅留服务端，
// 签名失败不得包装可能含密钥材料的底层错误，JWT 本身也不得写入日志。
package githubapp

import (
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrInvalidAppID      = errors.New("githubapp: app ID is required and must not contain surrounding whitespace")
	ErrInvalidPrivateKey = errors.New("githubapp: invalid RSA private key (PEM, minimum 2048 bits required)")
	ErrSigning           = errors.New("githubapp: App JWT signing failed")
)

// NewAppJWT signs a server-side RS256 App JWT with iss=appID. iat is backdated
// by 60 seconds; exp is nine minutes from now, making exp-iat at most ten
// minutes as well. PKCS#1 and PKCS#8 PEM-encoded RSA keys are supported.
// Neither the returned JWT nor privateKeyPEM may be logged or sent to clients.
func NewAppJWT(appID string, privateKeyPEM []byte) (string, error) {
	if appID == "" || strings.TrimSpace(appID) != appID {
		return "", ErrInvalidAppID
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyPEM)
	if err != nil || key.N.BitLen() < 2048 {
		return "", ErrInvalidPrivateKey
	}
	now := time.Now().UTC().Truncate(time.Second)
	claims := jwt.RegisteredClaims{
		Issuer:    appID,
		IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		return "", ErrSigning
	}
	return signed, nil
}
