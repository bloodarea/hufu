// Exec scopes loopback capabilities and temporary config to one child lifetime.
// Child diagnostics are streamed directly; wrapper errors never echo arguments.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bloodarea/hufu/internal/bridge"
	"github.com/bloodarea/hufu/internal/gitexec"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/spf13/cobra"
)

type childExitError struct{ code int }

func (*childExitError) Error() string { return "child process exited unsuccessfully" }

type execOptions struct {
	provider, scope, upstream string
	publish, push             bool
}

func newExecCommand(cfg *clientConfig) *cobra.Command {
	options := execOptions{}
	command := &cobra.Command{Use: "exec [options] -- <npm|git|pip|twine|cargo|registry-http> [args...]", Short: "Run a package client or Git through a scoped local bridge", Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.ToLower(filepath.Base(args[0]))
			name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".exe"), ".cmd"), ".bat")
			if name == "twine" && !options.publish {
				return errors.New("twine requires --allow-publish")
			}
			if !validExecTarget(name) {
				return errors.New("exec supports npm, git, pip, twine, cargo and registry-http commands only")
			}
			if options.provider == "" {
				return errors.New("exec requires --provider")
			}
			if name == "npm" && options.scope == "" {
				return errors.New("npm exec requires --scope @organization")
			}
			if name == "git" && !validUpstream(options.upstream) {
				return errors.New("git exec requires --upstream with an HTTPS origin")
			}
			if name == "cargo" && len(args) > 1 && args[1] == "publish" {
				if !options.publish {
					return errors.New("cargo publish requires --allow-publish")
				}
				for _, arg := range args[2:] {
					for _, flag := range []string{"--index", "--registry", "--token", "--config"} {
						if arg == flag || strings.HasPrefix(arg, flag+"=") {
							return errors.New("cargo publish uses the managed hufu registry; do not supply registry, index, token or config overrides")
						}
					}
				}
				args = append(args, "--registry", "hufu")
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
			// One authenticated session is shared by all child HTTP requests; every
			// request still opens a separate Proxy Stream and is authorized server-side.
			forwarder := tunnelForwarder{session: session}
			var env []string
			var cleanup func() error
			if name == "git" {
				env, cleanup, err = gitEnvironment(options, forwarder)
				if err != nil {
					return err
				}
			} else {
				driver := "npm"
				switch name {
				case "pip", "twine":
					driver = "pypi"
				case "cargo":
					driver = "cargo"
				case "registry-http":
					driver = "oci"
				case "mvn":
					driver = "maven"
				case "dotnet":
					driver = "nuget"
				case "gem":
					driver = "gems"
				case "composer":
					driver = "composer"
				case "mix":
					driver = "hex"
				}
				local, e := bridge.New(bridge.Config{ProviderID: options.provider, Scope: options.scope, Driver: driver,
					Forwarder: forwarder, Authorizer: bridge.AuthorizeFunc(func(_ context.Context, provider string, _ resource.Resource, action resource.Action) bool {
						return provider == options.provider && clientAllowsAction(driver, action, options)
					})})
				if e != nil {
					return errors.New("cannot create " + driver + " bridge")
				}
				cleanup = local.Close
				env = bridgeEnvironment(local, driver, os.Environ())
				if name == "twine" {
					env = setEnv(env, "TWINE_REPOSITORY_URL", strings.Replace(local.ClientURL("/legacy/"), local.CapabilitySegment(), "", 1),
						"TWINE_USERNAME", "hufu", "TWINE_PASSWORD", strings.TrimPrefix(local.CapabilitySegment(), "/c/"), "TWINE_NON_INTERACTIVE", "1")
				}
			}
			defer func() { _ = cleanup() }()
			cancelCleanup := context.AfterFunc(ctx, func() { _ = cleanup() })
			defer cancelCleanup()
			child, err := newChildCommand(ctx, args)
			if err != nil {
				return err
			}
			child.Env = env
			child.Stdin = cmd.InOrStdin()
			child.Stdout = cmd.OutOrStdout()
			child.Stderr = cmd.ErrOrStderr()
			child.WaitDelay = 2 * time.Second
			err = child.Run()
			if ctx.Err() != nil {
				return &childExitError{code: 130}
			}
			if err != nil {
				var exit *exec.ExitError
				if errors.As(err, &exit) {
					code := exit.ExitCode()
					if code < 1 {
						code = 1
					}
					return &childExitError{code: code}
				}
				return errors.New("cannot start child process")
			}
			return nil
		}}
	command.Flags().StringVar(&options.provider, "provider", os.Getenv("HUFU_PROVIDER"), "managed provider identifier")
	command.Flags().StringVar(&options.scope, "scope", os.Getenv("HUFU_NPM_SCOPE"), "managed npm scope, for example @organization")
	command.Flags().StringVar(&options.upstream, "upstream", os.Getenv("HUFU_GIT_UPSTREAM"), "managed Git HTTPS base URL to rewrite")
	command.Flags().BoolVar(&options.publish, "allow-publish", false, "explicitly permit local package publish forwarding (server policy still applies)")
	command.Flags().BoolVar(&options.push, "allow-push", false, "explicitly permit local Git push forwarding (server policy still applies)")
	return command
}
func validExecTarget(name string) bool {
	switch name {
	case "npm", "git", "pip", "twine", "cargo", "registry-http", "mvn", "dotnet", "gem", "composer", "mix":
		return true
	}
	return false
}

// clientAllowsAction mirrors the local intent to the server: the consumer still
// needs an explicit grant, and a write verb additionally requires the operator's
// opt-in flag. Read is the default.
func clientAllowsAction(driver string, action resource.Action, options execOptions) bool {
	switch driver {
	case "npm":
		return action == resource.NPMInstall || options.publish && action == resource.NPMPublish
	case "pypi":
		return action == resource.PyPIFetch || options.publish && action == resource.PyPIPublish
	case "cargo":
		return action == resource.CargoFetch || options.publish && action == resource.CargoPublish
	case "oci":
		return action == resource.OCIPull || options.push && action == resource.OCIPush
	case "maven":
		return action == resource.MavenFetch || options.push && action == resource.MavenDeploy
	case "nuget":
		return action == resource.NuGetFetch || options.push && action == resource.NuGetPush
	case "gems":
		return action == resource.GemsFetch || options.push && action == resource.GemsPush
	case "composer":
		// A Composer mirror is read-only, so there is no write verb to forward.
		return action == resource.ComposerFetch
	case "hex":
		return action == resource.HexFetch
	}
	return false
}

// bridgeEnvironment points the native client at the loopback bridge. Each
// ecosystem has its own knob, so no client is tricked into rewriting a global
// configuration file.
func bridgeEnvironment(b *bridge.Bridge, driver string, env []string) []string {
	switch driver {
	case "npm":
		return b.CommandEnv(env)
	case "pypi":
		// pip can only authenticate through the URL, so the capability travels as
		// a leading path segment rather than a credential file.
		return setEnv(env, "PIP_INDEX_URL", b.ClientURL("/simple"),
			"PIP_TRUSTED_HOST", "127.0.0.1",
			"PIP_NO_CACHE_DIR", "1")
	case "cargo":
		// Cargo only learns a registry from its config file, so the bridge
		// writes a temporary CARGO_HOME carrying just that config.
		return b.CargoEnv(env)
	case "oci":
		// A distribution client learns its registry from a config file, and it
		// authenticates by challenge rather than by a header we can inject. The
		// bridge speaks that protocol at its own /v2/, so the client is pointed
		// there and gets its credential from the bridge's token endpoint.
		return b.OCIConfigEnv(env)
	case "maven":
		return b.GenericEnv(env, "HUFU_MAVEN_REPOSITORY", "/")
	case "nuget":
		return b.GenericEnv(env, "HUFU_NUGET_SOURCE", "/v3/index.json")
	case "gems":
		return b.GenericEnv(env, "HUFU_GEM_SOURCE", "/")
	case "composer":
		return b.GenericEnv(env, "HUFU_COMPOSER_REPOSITORY", "/")
	case "hex":
		return b.GenericEnv(env, "HUFU_HEX_REPO", "/")
	default:
		return setEnv(env, "HUFU_REGISTRY_URL", b.ClientURL("/v2"))
	}
}

// setEnv replaces the named keys instead of appending duplicates.
func setEnv(env []string, pairs ...string) []string {
	replaced := map[string]bool{}
	for i := 0; i < len(pairs); i += 2 {
		replaced[strings.ToUpper(pairs[i])] = true
	}
	out := make([]string, 0, len(env)+len(pairs)/2)
	for _, entry := range env {
		key, _, found := strings.Cut(entry, "=")
		if found && replaced[strings.ToUpper(key)] {
			continue
		}
		out = append(out, entry)
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, pairs[i]+"="+pairs[i+1])
	}
	return out
}

func validUpstream(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && !strings.ContainsAny(raw, "\r\n\x00")
}

func gitEnvironment(options execOptions, forwarder bridge.UpstreamForwarder) ([]string, func() error, error) {
	if !validProviderID(options.provider) {
		return nil, nil, errors.New("invalid Git provider")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, errors.New("cannot create Git bridge")
	}
	var capability [32]byte
	if _, err = rand.Read(capability[:]); err != nil {
		_ = listener.Close()
		return nil, nil, errors.New("cannot create local capability")
	}
	localCap := hex.EncodeToString(capability[:])
	clear(capability[:])
	prefix := "/p/" + options.provider + "/"
	localURL := "http://" + listener.Addr().String() + prefix
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "hufu" || subtle.ConstantTimeCompare([]byte(password), []byte(localCap)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="hufu-local"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		route := "/" + strings.TrimPrefix(r.URL.Path, prefix)
		_, action, e := resource.Resolve("genericgit", r.Method, route, r.URL.RawQuery)
		if e != nil || action != resource.GitPull && !(options.push && action == resource.GitPush) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		request := r.Clone(r.Context())
		target := *r.URL
		target.Path = route
		target.RawPath = ""
		request.URL = &target
		request.Header = r.Header.Clone()
		request.Header.Del("Authorization")
		request.Header.Del("Proxy-Authorization")
		request.Header.Del("Cookie")
		response, e := forwarder.Forward(r.Context(), options.provider, request)
		if e != nil || response == nil {
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		for _, key := range []string{"Content-Type", "Content-Length", "Content-Encoding", "Cache-Control", "ETag", "Last-Modified", "Expires", "Vary"} {
			for _, value := range response.Header.Values(key) {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, response.Body)
		}
	})
	environment, err := gitexec.NewEnvironment(gitexec.RewriteConfig{UpstreamURL: options.upstream, LocalURL: localURL, LocalCap: localCap})
	if err != nil {
		_ = listener.Close()
		return nil, nil, errors.New("cannot create isolated Git environment")
	}
	go func() { _ = server.Serve(listener) }()
	cleanup := func() error { _ = server.Close(); return environment.Cleanup() }
	env := environment.Env()
	// Include the URL rewrite in the command-scoped parameter channel as well;
	// the URL-scoped local credential remains in gitexec's private temporary file.
	parameter := "url." + localURL + ".insteadOf=" + strings.TrimRight(options.upstream, "/") + "/"
	parameter = "'" + strings.ReplaceAll(parameter, "'", "'\\''") + "'"
	env = append(env, "GIT_CONFIG_PARAMETERS="+parameter)
	return env, cleanup, nil
}

func validProviderID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, ch := range value {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}
