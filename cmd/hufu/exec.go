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
	command := &cobra.Command{Use: "exec [options] -- <npm|git> [args...]", Short: "Run npm or Git through a scoped local bridge", Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.ToLower(filepath.Base(args[0]))
			name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".exe"), ".cmd"), ".bat")
			if name != "npm" && name != "git" {
				return errors.New("exec supports npm and git commands only")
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
			if name == "npm" {
				local, e := bridge.New(bridge.Config{ProviderID: options.provider, Scope: options.scope, Forwarder: forwarder, Authorizer: bridge.AuthorizeFunc(func(_ context.Context, provider string, _ resource.Resource, action resource.Action) bool {
					return provider == options.provider && (action == resource.NPMInstall || options.publish && action == resource.NPMPublish)
				})})
				if e != nil {
					return errors.New("cannot create npm bridge")
				}
				cleanup = local.Close
				env = local.CommandEnv(os.Environ())
			} else {
				env, cleanup, err = gitEnvironment(options, forwarder)
				if err != nil {
					return err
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
	command.Flags().BoolVar(&options.publish, "allow-publish", false, "explicitly permit local npm publish forwarding (server policy still applies)")
	command.Flags().BoolVar(&options.push, "allow-push", false, "explicitly permit local Git push forwarding (server policy still applies)")
	return command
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
