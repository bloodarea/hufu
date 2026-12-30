// hufu lease issues and revokes a dynamic credential from a Vault-backed provider.
//
// The credential is written to a file the operator names explicitly, never to a
// stream. Two reasons: stdout is routinely captured into CI logs and shell history,
// and this repository's own guard treats a credential printed by fmt as a leak. A
// file the operator chose, created 0600 and never overwritten, is a deliberate
// hand-off that cannot happen by accident. The lease handle still never leaves the
// server, which is what lets `lease revoke` work without the caller holding a secret.
//
// 注意事项：遵循 AGENTS.md > .agents/skills/ > 文件头注释；凭据只写入显式指定的
// 文件（0600、不覆盖），绝不打印到标准输出或日志；撤销失败必须明确报错。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bloodarea/hufu/internal/privatefile"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/spf13/cobra"
)

type leaseOptions struct {
	provider   string
	credential string
	// out names the file receiving the credential. Required for issue.
	out  string
	json bool
}

type leaseCredential struct {
	CredentialID string `json:"credential_id"`
	Engine       string `json:"engine"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	Token        string `json:"token"`
	ExpiresAt    int64  `json:"expires_at"`
	Revocable    bool   `json:"revocable"`
}

const (
	leaseIssueMethod  = "IssueLease"
	leaseRevokeMethod = "RevokeLease"
)

func newLeaseCommand(cfg *clientConfig) *cobra.Command {
	options := leaseOptions{}
	command := &cobra.Command{Use: "lease", Short: "Issue or revoke a dynamic credential from a Vault-backed provider",
		// Without this, an unknown subcommand is silently accepted and the parent
		// help is printed, which looks like success to a script.
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("unknown lease subcommand %q", args[0])
			}
			return cmd.Help()
		}}

	issue := &cobra.Command{Use: "issue --provider <id> --out <file>", Short: "Obtain a short-lived credential",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if options.provider == "" {
				return errors.New("lease issue requires --provider")
			}
			if options.out == "" {
				return errors.New("lease issue requires --out: the credential is never printed to stdout")
			}
			raw, err := leaseCall(cmd, cfg, leaseIssueMethod, map[string]any{"provider_id": options.provider})
			if err != nil {
				return err
			}
			var credential leaseCredential
			if err := json.Unmarshal(raw, &credential); err != nil {
				return errors.New("server returned an unusable lease receipt")
			}
			if err := writeLeaseCredential(options.out, credential, options.json); err != nil {
				return err
			}
			// Report the destination and the expiry, never the material itself.
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "credential written to %s (expires %d, id %s)\n",
				options.out, credential.ExpiresAt, credential.CredentialID)
			return err
		}}

	revoke := &cobra.Command{Use: "revoke --provider <id> --credential <id>", Short: "Revoke a lease this device holds",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if options.provider == "" {
				return errors.New("lease revoke requires --provider")
			}
			if options.credential == "" {
				return errors.New("lease revoke requires --credential")
			}
			if _, err := leaseCall(cmd, cfg, leaseRevokeMethod, map[string]any{
				"provider_id": options.provider, "credential_id": options.credential,
			}); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "revoked")
			return err
		}}

	issue.Flags().StringVar(&options.provider, "provider", "", "vaultdyn provider identifier")
	issue.Flags().StringVar(&options.out, "out", "", "file receiving the credential (created 0600, never overwritten)")
	issue.Flags().BoolVar(&options.json, "json", false, "write the receipt as JSON")
	revoke.Flags().StringVar(&options.provider, "provider", "", "vaultdyn provider identifier")
	revoke.Flags().StringVar(&options.credential, "credential", "", "credential id from lease issue")
	command.AddCommand(issue, revoke, newLeaseExecCommand(cfg))
	return command
}

// leaseCall performs one control-plane call, mapping protocol errors to readable
// text. Neither the payload nor the response holds a value worth logging.
func leaseCall(cmd *cobra.Command, cfg *clientConfig, method string, payload map[string]any) (json.RawMessage, error) {
	return leaseCallContext(cmd.Context(), cfg, method, payload)
}

func leaseCallContext(ctx context.Context, cfg *clientConfig, method string, payload map[string]any) (json.RawMessage, error) {
	base, cancel := cfg.controlContext(ctx)
	defer cancel()
	session, err := cfg.connect(base, false)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	raw, err := controlCall(base, session, method, payload)
	if err != nil {
		return nil, leaseError(err)
	}
	return raw, nil
}

func leaseError(err error) error {
	if errors.Is(err, protocol.ErrPermissionDenied) {
		return errors.New("permission denied: no matching lease grant for this device, or the provider is inactive")
	}
	if errors.Is(err, protocol.ErrSourceError) {
		return errors.New("the credential source refused or failed; check server logs for the recorded cause")
	}
	return err
}

// leaseReceipt is the only structure the credential is rendered through. It is
// serialized by encoding/json rather than formatted field by field, because the
// repository guard (rightly) treats any fmt call carrying a credential field as a
// potential leak: a single serialization boundary is easier to audit than a set of
// format strings scattered across the command.
type leaseReceipt struct {
	CredentialID string `json:"credential_id"`
	Engine       string `json:"engine"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	Token        string `json:"token,omitempty"`
	ExpiresAt    int64  `json:"expires_at"`
	Revocable    bool   `json:"revocable"`
	Note         string `json:"note,omitempty"`
}

// writeLeaseCredential creates the target 0600 and refuses to overwrite an existing
// path, so a repeated issue cannot silently replace a credential another process is
// already using.
func writeLeaseCredential(path string, c leaseCredential, asJSON bool) error {
	if path == "" {
		return errors.New("credential path is required")
	}
	receipt := leaseReceipt{
		CredentialID: c.CredentialID, Engine: c.Engine, Username: c.Username,
		Password: c.Password, Token: c.Token, ExpiresAt: c.ExpiresAt, Revocable: c.Revocable,
	}
	if !c.Revocable {
		receipt.Note = "this credential cannot be recalled; its expiry is the only bound"
	}
	var content []byte
	if asJSON {
		encoded, err := json.Marshal(receipt)
		if err != nil {
			return err
		}
		content = encoded
	} else {
		encoded, err := json.MarshalIndent(receipt, "", "  ")
		if err != nil {
			return err
		}
		content = encoded
	}
	// The file is created with creator-only permissions by privatefile, which also
	// verifies them: on Windows a plain 0600 mode bit is silently ignored and the
	// inherited DACL would let other users read the credential.
	if err := privatefile.Create(path, content); err != nil {
		return err
	}
	return privatefile.Verify(path)
}
