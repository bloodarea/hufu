// Command hufu provides client enrollment and scoped subprocess access.
// Device keys stay in protected storage; diagnostics never include credentials.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/tunnel"
	productversion "github.com/bloodarea/hufu/internal/version"
	"github.com/spf13/cobra"
)

// version preserves the CLI v-prefix while using the canonical product version.
var version = productversion.CLI()

type statusReport struct {
	Server      string                   `json:"server,omitempty"`
	Trusted     bool                     `json:"trusted"`
	Connection  string                   `json:"connection"`
	Identity    string                   `json:"identity"`
	Fingerprint string                   `json:"fingerprint,omitempty"`
	SecureStore string                   `json:"secure_store"`
	BindFlow    string                   `json:"bind_flow"`
	TrustedPins map[string]tunnel.PinSet `json:"trusted_pins"`
}

func main() {
	if err := newRootCommand().Execute(); err != nil {
		var child *childExitError
		if errors.As(err, &child) {
			os.Exit(child.code)
		}
		_, _ = fmt.Fprintln(os.Stderr, "hufu:", err)
		os.Exit(1)
	}
}

func newRootCommand() *cobra.Command { return newRootWithDependencies(defaultDependencies()) }

func newRootWithDependencies(deps clientDependencies) *cobra.Command {
	cfg := &clientConfig{deps: deps}
	root := &cobra.Command{Use: "hufu", Short: "Hufu client", Version: version, SilenceErrors: true, SilenceUsage: true}
	root.SetVersionTemplate("{{.Version}}\n")
	root.PersistentFlags().StringVar(&cfg.dataDir, "data-dir", "", "client configuration directory")
	root.PersistentFlags().StringVar(&cfg.identityFile, "identity-file", "", "explicitly use an encrypted client identity file")
	root.PersistentFlags().StringVar(&cfg.passphraseFile, "identity-passphrase-file", "", "read the identity passphrase from an owner-only file")
	root.PersistentFlags().StringVar(&cfg.server, "server", os.Getenv("HUFU_SERVER"), "server host:port (or HUFU_SERVER)")
	root.PersistentFlags().DurationVar(&cfg.timeout, "timeout", 15*time.Second, "connection and control request timeout")
	root.PersistentFlags().BoolVar(&cfg.pinOnly, "spki-pin-only", false, "explicitly allow a hostname mismatch with a verified SPKI pin")
	root.AddCommand(newConnectCommand(cfg), newTrustCommand(&cfg.dataDir), newBindCommand(cfg), newStatusCommand(cfg), newExecCommand(cfg), newServeCommand(cfg), newGitHelperCommand(cfg), newLeaseCommand(cfg), newModelCommand(cfg))
	return root
}

func newTrustCommand(dataDir *string) *cobra.Command {
	trust := &cobra.Command{Use: "trust", Short: "Manage pinned Hufu servers"}
	var server string
	var pins []string
	var asJSON bool
	add := &cobra.Command{Use: "add", Short: "Add out-of-band verified server SPKI pins", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if server == "" || len(pins) == 0 {
				return errors.New("trust add requires --server and --pin")
			}
			root, err := clientDataDir(*dataDir)
			if err != nil {
				return err
			}
			trustStore := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: filepath.Join(root, "trust")})
			for _, pin := range pins {
				if err := trustStore.Add(cmd.Context(), server, pin); err != nil {
					return errors.New("cannot persist server trust: invalid endpoint, pin, or trust storage")
				}
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]bool{"trusted": true})
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "trusted SPKI pin recorded")
			return err
		}}
	add.Flags().StringVar(&server, "server", "", "server host:port")
	add.Flags().StringArrayVar(&pins, "pin", nil, "out-of-band verified sha256 SPKI fingerprint (repeat for rotation)")
	add.Flags().BoolVar(&asJSON, "json", false, "emit structured JSON")
	_ = add.MarkFlagRequired("server")
	_ = add.MarkFlagRequired("pin")
	trust.AddCommand(add)
	return trust
}

func newStatusCommand(cfg *clientConfig) *cobra.Command {
	var asJSON, connect bool
	command := &cobra.Command{Use: "status", Short: "Show local Hufu client readiness", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			root, err := clientDataDir(cfg.dataDir)
			if err != nil {
				return err
			}
			report := statusReport{Server: cfg.server, Connection: "not_connected", Identity: "unavailable", SecureStore: "OS keyring (no plaintext fallback)", BindFlow: "device_flow", TrustedPins: map[string]tunnel.PinSet{}}
			var device *identity.Device
			var identityErr error
			if cfg.usesEncryptedIdentity() {
				report.SecureStore = "encrypted file (explicit opt-in)"
				device, identityErr = cfg.encryptedDevice(false)
				if identityErr != nil && !errors.Is(identityErr, identity.ErrNotFound) {
					return identityErr
				}
			} else {
				device, identityErr = identity.LoadDevice(cfg.deps.store, clientIdentityAccount)
			}
			switch {
			case identityErr == nil:
				report.Identity = "present"
				report.Fingerprint, _ = device.Fingerprint()
			case errors.Is(identityErr, identity.ErrNotFound):
				report.Identity = "not_enrolled"
			case errors.Is(identityErr, identity.ErrSecureStoreUnavailable):
				report.Identity = "secure_store_unavailable"
			}
			trust := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: filepath.Join(root, "trust")})
			servers := []string{cfg.server}
			if cfg.server == "" {
				servers = nil
				entries, readErr := os.ReadDir(filepath.Join(root, "trust"))
				if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
					return errors.New("cannot read server trust")
				}
				for _, entry := range entries {
					if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
						raw, e := hex.DecodeString(strings.TrimSuffix(entry.Name(), ".json"))
						if e == nil {
							servers = append(servers, string(raw))
						}
					}
				}
			}
			for _, server := range servers {
				pins, e := trust.Pins(cmd.Context(), server)
				if e == nil {
					report.TrustedPins[server] = pins
					if server == cfg.server {
						report.Trusted = true
					}
				} else if !errors.Is(e, tunnel.ErrNoPins) {
					return errors.New("cannot read server trust")
				}
			}
			if connect {
				if cfg.server == "" {
					return errors.New("status --connect requires --server or HUFU_SERVER")
				}
				ctx, cancel := cfg.controlContext(cmd.Context())
				defer cancel()
				session, e := cfg.connect(ctx, false)
				if e != nil {
					report.Connection = "unavailable"
				} else {
					defer session.Close()
					if _, e = controlCall(ctx, session, "Ping", map[string]any{}); e == nil {
						report.Connection = "connected"
					} else {
						report.Connection = "unavailable"
					}
				}
			}
			if asJSON {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(report)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Connection: %s\nIdentity: %s\nSecure store: %s\nTrusted servers: %d\n", report.Connection, report.Identity, report.SecureStore, len(report.TrustedPins))
			return err
		}}
	command.Flags().BoolVar(&asJSON, "json", false, "emit structured JSON")
	command.Flags().BoolVar(&connect, "connect", false, "probe the server using a pinned TLS control session")
	return command
}

func clientDataDir(override string) (string, error) {
	if override == "" {
		override = os.Getenv("HUFU_DATA_DIR")
	}
	if override == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", errors.New("cannot determine client configuration directory")
		}
		override = filepath.Join(base, "hufu")
	}
	if err := os.MkdirAll(override, 0o700); err != nil {
		return "", errors.New("cannot create client data directory")
	}
	return override, nil
}

func (c *clientConfig) controlContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := c.timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return context.WithTimeout(ctx, timeout)
}
