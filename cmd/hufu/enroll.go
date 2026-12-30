// 注意事项：绑定短码是唯一一次性凭据，只能打印给操作者，禁止写入日志或文件。
package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"unicode"

	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/tunnel"
)

// requestBindCode runs the two-phase BindRequest: server nonce, then the device
// proof of possession. It returns only the one-time approval code.
func requestBindCode(ctx context.Context, session *tunnel.Session, device *identity.Device) (string, error) {
	raw, err := controlCall(ctx, session, "BindRequest", struct {
		Phase string `json:"phase"`
	}{"challenge"})
	if err != nil {
		return "", err
	}
	var challenge struct {
		Challenge []byte `json:"challenge"`
	}
	if json.Unmarshal(raw, &challenge) != nil || len(challenge.Challenge) != 32 {
		return "", errors.New("invalid enrollment challenge")
	}
	signature, err := device.Sign(rand.Reader, challenge.Challenge, crypto.Hash(0))
	if err != nil {
		return "", errors.New("cannot sign enrollment challenge")
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "hufu-client"
	}
	fingerprint, err := device.Fingerprint()
	if err != nil {
		return "", errors.New("cannot identify device")
	}
	publicKey, ok := device.Public().(ed25519.PublicKey)
	if !ok {
		return "", errors.New("cannot read device public key")
	}
	payload := bind.Payload{
		PubkeyEd25519: publicKey, Fingerprint: fingerprint, Hostname: hostname,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Challenge: challenge.Challenge, Signature: signature,
	}
	raw, err = controlCall(ctx, session, "BindRequest", payload)
	if err != nil {
		return "", err
	}
	var result struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(raw, &result) != nil || len(result.Code) != bind.CodeDigits {
		return "", errors.New("invalid enrollment response")
	}
	for _, ch := range result.Code {
		if ch > unicode.MaxASCII || ch < '0' || ch > '9' {
			return "", errors.New("invalid enrollment response")
		}
	}
	return result.Code, nil
}
