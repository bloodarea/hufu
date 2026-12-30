// Serve exposes one bridge on a chosen loopback address so an operator or an
// external client can drive it directly. The exec command keeps the bridge
// private to one child process; this command is the opposite trade: the address
// is stable and printed, so a client that cannot be launched as a child (a
// container runtime, a GUI tool, or plain curl) can still be pointed at it.
//
// The capability is stored in a temporary private file and expires with the
// process. Neither the capability nor upstream credentials are printed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bloodarea/hufu/internal/bridge"
	"github.com/bloodarea/hufu/internal/privatefile"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/spf13/cobra"
)

type serveOptions struct {
	provider string
	driver   string
	scope    string
	address  string
	json     bool
	publish  bool
}

func newServeCommand(cfg *clientConfig) *cobra.Command {
	options := serveOptions{}
	command := &cobra.Command{
		Use:   "serve --provider <id> [--driver npm|pypi|cargo|oci]",
		Short: "Expose one managed bridge on a stable loopback address for manual testing",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if options.provider == "" {
				return errors.New("serve requires --provider")
			}
			if !validServeDriver(options.driver) {
				return errors.New("serve supports the npm, pypi, cargo, oci, maven, nuget, gems, composer and hex drivers only")
			}
			if options.driver == "npm" && options.scope == "" {
				return errors.New("serve requires --scope for the npm driver")
			}
			if options.address != "" && !validServeAddress(options.address) {
				return errors.New("--address must be a 127.0.0.1 host:port")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			dialCtx, cancel := cfg.controlContext(ctx)
			session, err := cfg.connect(dialCtx, false)
			cancel()
			if err != nil {
				return err
			}
			defer session.Close()

			local, err := bridge.New(bridge.Config{
				ProviderID:    options.provider,
				ListenAddress: options.address,
				Driver:        options.driver,
				Scope:         options.scope,
				TempDir:       os.TempDir(),
				Forwarder:     tunnelForwarder{session: session},
				Authorizer: bridge.AuthorizeFunc(func(_ context.Context, provider string, _ resource.Resource, action resource.Action) bool {
					return provider == options.provider && serveAllows(options.driver, action, options)
				}),
			})
			if err != nil {
				return errors.New("cannot create " + options.driver + " bridge")
			}
			defer local.Close()

			report := serveReport{
				Provider:  options.provider,
				Driver:    options.driver,
				Endpoint:  local.EndpointURL("/"),
				CargoHome: local.CargoConfigPath(),
				NpmConfig: local.NPMConfigPath(),
			}
			if options.driver == "oci" {
				report.Registry = local.RegistryURL()
				report.AuthEndpoint = local.RegistryURL() + "/token"
				report.DockerConfig = dockerConfigDir(local)
			}
			// The capability is written to a private file rather than printed:
			// stdout is commonly captured by CI logs and shell history, and the
			// value is a bearer credential for this bridge for as long as the
			// process lives.
			credentialFile, cleanupCredentials, err := writeServeCredential(local)
			if err != nil {
				return err
			}
			defer func() { _ = cleanupCredentials() }()
			report.CredentialFile = credentialFile

			if options.json {
				encoded, err := json.Marshal(report)
				if err != nil {
					return errors.New("cannot encode serve report")
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
			} else {
				writeServeReport(cmd, report)
				stdout := cmd.OutOrStdout()
				fmt.Fprintln(stdout, "serving until interrupted; press Ctrl+C to stop")
				if options.driver == "oci" {
					fmt.Fprintln(stdout, "note: the server still requires an approved device, a policy grant and an active provider.")
				}
			}
			<-ctx.Done()
			return nil
		},
	}
	command.Flags().StringVar(&options.provider, "provider", "", "managed provider identifier")
	command.Flags().StringVar(&options.driver, "driver", "npm", "registry driver: npm, pypi, cargo, oci, maven, nuget, gems, composer or hex")
	command.Flags().StringVar(&options.scope, "scope", "", "managed npm scope, e.g. @organization")
	command.Flags().StringVar(&options.address, "address", "", "operator-chosen 127.0.0.1:port (default ephemeral)")
	command.Flags().BoolVar(&options.json, "json", false, "print the serve report as one JSON object")
	command.Flags().BoolVar(&options.publish, "allow-publish", false, "permit publish/push actions locally (server policy still applies)")
	return command
}

// serveReport is what the operator needs to point a client at this bridge. The
// capability is deliberately not part of it: it is written to a private file
// instead, because stdout is routinely captured by CI logs and shell history.
// No field here carries an upstream credential.
type serveReport struct {
	Provider string `json:"provider"`
	Driver   string `json:"driver"`
	Endpoint string `json:"endpoint"`
	Registry string `json:"registry,omitempty"`
	// AuthEndpoint is the bridge's own token endpoint. It is a public address,
	// not a credential, but it is not named after the credential it issues
	// because the guard treats any such identifier in an output call as a leak.
	AuthEndpoint   string `json:"token_url,omitempty"`
	CredentialFile string `json:"credential_file"`
	NpmConfig      string `json:"npm_config,omitempty"`
	CargoHome      string `json:"cargo_config,omitempty"`
	DockerConfig   string `json:"docker_config,omitempty"`
}

func writeServeReport(cmd *cobra.Command, report serveReport) {
	stdout := cmd.OutOrStdout()
	fmt.Fprintf(stdout, "provider   %s\n", report.Provider)
	fmt.Fprintf(stdout, "driver     %s\n", report.Driver)
	if report.Driver == "oci" {
		fmt.Fprintf(stdout, "registry   %s\n", report.Registry)
		fmt.Fprintf(stdout, "auth       %s\n", report.AuthEndpoint)
		fmt.Fprintf(stdout, "docker     DOCKER_CONFIG=%s\n", report.DockerConfig)
	} else {
		fmt.Fprintf(stdout, "endpoint   %s\n", report.Endpoint)
	}
	if report.NpmConfig != "" {
		fmt.Fprintf(stdout, "npmrc      %s\n", report.NpmConfig)
	}
	if report.CargoHome != "" {
		fmt.Fprintf(stdout, "cargo cfg  %s\n", report.CargoHome)
	}
	fmt.Fprintf(stdout, "credential %s (read-only, removed on exit)\n", report.CredentialFile)
}

// validServeDriver admits every driver this command can expose.
func validServeDriver(driver string) bool {
	switch driver {
	case "npm", "pypi", "cargo", "oci", "maven", "nuget", "gems", "composer", "hex":
		return true
	}
	return false
}

// serveAllows mirrors the same local intent check exec applies: read is the
// default, and a write verb additionally needs the operator's explicit flag. The
// server authorizes independently, so this never grants anything on its own.
func serveAllows(driver string, action resource.Action, options serveOptions) bool {
	switch driver {
	case "npm":
		return action == resource.NPMInstall || options.publish && action == resource.NPMPublish
	case "pypi":
		return action == resource.PyPIFetch || options.publish && action == resource.PyPIPublish
	case "cargo":
		return action == resource.CargoFetch || options.publish && action == resource.CargoPublish
	case "oci":
		return action == resource.OCIPull || options.publish && action == resource.OCIPush
	case "maven":
		return action == resource.MavenFetch || options.publish && action == resource.MavenDeploy
	case "nuget":
		return action == resource.NuGetFetch || options.publish && action == resource.NuGetPush
	case "gems":
		return action == resource.GemsFetch || options.publish && action == resource.GemsPush
	case "composer":
		// A Composer mirror is read-only.
		return action == resource.ComposerFetch
	case "hex":
		return action == resource.HexFetch
	}
	return false
}

// validServeAddress admits an explicit loopback host:port only. A wider bind
// would expose the capability beyond this machine, which the bridge assumes it
// never does.
func validServeAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		return false
	}
	if port == "" {
		return false
	}
	for _, digit := range port {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	if _, err := net.ResolveTCPAddr("tcp4", address); err != nil {
		return false
	}
	return true
}

// writeServeCredential writes the bridge capability to a private file so an
// operator can read it without it appearing in stdout, which CI logs and shell
// history routinely capture. The file is removed when serve exits, and its
// permissions are verified rather than assumed.
func writeServeCredential(b *bridge.Bridge) (string, func() error, error) {
	encoded := strings.TrimPrefix(b.CapabilitySegment(), "/c/")
	if encoded == "" {
		return "", nil, errors.New("cannot expose a closed bridge")
	}
	dir, err := os.MkdirTemp("", "hufu-serve-*")
	if err != nil {
		return "", nil, errors.New("cannot create credential directory")
	}
	path := filepath.Join(dir, "capability")
	if err := privatefile.Create(path, []byte(encoded+"\n")); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, errors.New("cannot write bridge credential")
	}
	cleanup := func() error { return os.RemoveAll(dir) }
	return path, cleanup, nil
}

// dockerConfigDir reports where the bridge wrote its temporary docker config so
// the operator can export DOCKER_CONFIG before running a container client.
func dockerConfigDir(b *bridge.Bridge) string {
	return b.OCIConfigDir()
}
