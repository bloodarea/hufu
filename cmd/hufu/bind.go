// Enrollment uses a server-issued nonce and the device signer; no private key
// or proof material is printed. Both phases use the BindRequest C4 method.
package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"unicode"

	"github.com/bloodarea/hufu/internal/bind"
	"github.com/spf13/cobra"
)

func newBindCommand(cfg *clientConfig) *cobra.Command {
	var asJSON bool
	command := &cobra.Command{Use: "bind", Short: "Enroll this client with a Hufu server", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := cfg.controlContext(cmd.Context())
			defer cancel()
			session, device, err := cfg.connectDevice(ctx, true)
			if err != nil {
				return err
			}
			defer session.Close()
			raw, err := controlCall(ctx, session, "BindRequest", struct {
				Phase string `json:"phase"`
			}{"challenge"})
			if err != nil {
				return err
			}
			var challenge struct {
				Challenge []byte `json:"challenge"`
			}
			if json.Unmarshal(raw, &challenge) != nil || len(challenge.Challenge) != 32 {
				return errors.New("invalid enrollment challenge")
			}
			signature, err := device.Sign(rand.Reader, challenge.Challenge, crypto.Hash(0))
			if err != nil {
				return errors.New("cannot sign enrollment challenge")
			}
			hostname, err := os.Hostname()
			if err != nil || hostname == "" {
				hostname = "hufu-client"
			}
			fingerprint, err := device.Fingerprint()
			if err != nil {
				return errors.New("cannot identify device")
			}
			payload := bind.Payload{PubkeyEd25519: device.Public().(ed25519.PublicKey), Fingerprint: fingerprint, Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, Challenge: challenge.Challenge, Signature: signature}
			raw, err = controlCall(ctx, session, "BindRequest", payload)
			if err != nil {
				return err
			}
			var result struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(raw, &result) != nil || len(result.Code) != bind.CodeDigits {
				return errors.New("invalid enrollment response")
			}
			for _, ch := range result.Code {
				if ch > unicode.MaxASCII || ch < '0' || ch > '9' {
					return errors.New("invalid enrollment response")
				}
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
					Code        string `json:"code"`
					Status      string `json:"status"`
					Instruction string `json:"instruction"`
				}{result.Code, "pending", "请在服务端执行 hufud admin device approve"})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "绑定短码：%s\n请在服务端执行 hufud admin device approve\n", result.Code)
			return err
		}}
	command.Flags().BoolVar(&asJSON, "json", false, "emit binding code and pending status as JSON")
	return command
}
