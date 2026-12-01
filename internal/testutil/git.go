// 注意事项：仅供测试使用；Git Smart HTTP 仅监听 127.0.0.1，且通过真实 git 子进程提供服务。
package testutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// GitSmartHTTPServer is a local Git Smart HTTP server backed by real git
// upload-pack/receive-pack subprocesses. It is intentionally bound to
// 127.0.0.1 and is suitable only for offline integration tests.
type GitSmartHTTPServer struct {
	listener net.Listener
	server   *http.Server
	root     string
	mu       sync.RWMutex
	repos    map[string]string
}

// NewGitSmartHTTPServer starts a loopback server. repoRoot may be a bare
// repository itself or a directory containing <owner>/<repo>.git repositories.
func NewGitSmartHTTPServer(repoRoot string) (*GitSmartHTTPServer, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return nil, errors.New("testutil: git repository root is required")
	}
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &GitSmartHTTPServer{listener: listener, root: root, repos: make(map[string]string)}
	s.server = &http.Server{Handler: s}
	go func() { _ = s.server.Serve(listener) }()
	return s, nil
}

// NewGitServer is a short alias used by integration tests.
func NewGitServer(repoRoot string) (*GitSmartHTTPServer, error) {
	return NewGitSmartHTTPServer(repoRoot)
}

// AddRepository explicitly maps owner/repo to a bare repository path.
func (s *GitSmartHTTPServer) AddRepository(owner, repo, path string) error {
	key, err := gitRepoKey(owner, repo)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return errors.New("testutil: git repository path is not a directory")
	}
	s.mu.Lock()
	s.repos[key] = abs
	s.mu.Unlock()
	return nil
}

func (s *GitSmartHTTPServer) URL() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return "http://" + s.listener.Addr().String()
}
func (s *GitSmartHTTPServer) Addr() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}
func (s *GitSmartHTTPServer) Close() error {
	if s == nil || s.server == nil {
		return nil
	}
	return s.server.Close()
}

func (s *GitSmartHTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := strings.Trim(r.URL.Path, "/")
	var service, repoPath string
	var advertise bool
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/info/refs"):
		service = r.URL.Query().Get("service")
		if service != "git-upload-pack" && service != "git-receive-pack" {
			http.Error(w, "unsupported git service", http.StatusBadRequest)
			return
		}
		repoPath = strings.TrimSuffix(path, "/info/refs")
		advertise = true
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/git-upload-pack"):
		service, repoPath = "git-upload-pack", strings.TrimSuffix(path, "/git-upload-pack")
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/git-receive-pack"):
		service, repoPath = "git-receive-pack", strings.TrimSuffix(path, "/git-receive-pack")
	default:
		http.NotFound(w, r)
		return
	}
	repo, err := s.resolveRepo(repoPath)
	if err != nil {
		http.Error(w, "repository not found", http.StatusNotFound)
		return
	}
	output, err := runGitService(r.Context(), repo, service, advertise, r.Header.Get("Git-Protocol"), r.Body)
	if err != nil {
		http.Error(w, "git service failed", http.StatusInternalServerError)
		return
	}
	if advertise {
		w.Header().Set("Content-Type", "application/x-"+service+"-advertisement")
		w.Header().Set("Cache-Control", "no-cache")
		payload := []byte("# service=" + service + "\n")
		fmt.Fprintf(w, "%04x", len(payload)+4)
		_, _ = w.Write(payload)
		_, _ = w.Write([]byte("0000"))
		_, _ = w.Write(output)
		return
	}
	w.Header().Set("Content-Type", "application/x-"+strings.TrimPrefix(service, "git-")+"-result")
	_, _ = w.Write(output)
}

func (s *GitSmartHTTPServer) resolveRepo(requestPath string) (string, error) {
	clean := strings.Trim(requestPath, "/")
	parts := strings.Split(clean, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." {
		return "", errors.New("invalid repository path")
	}
	key := parts[0] + "/" + strings.TrimSuffix(parts[1], ".git")
	s.mu.RLock()
	mapped := s.repos[key]
	s.mu.RUnlock()
	if mapped != "" {
		return mapped, nil
	}
	candidate := filepath.Join(s.root, parts[0], parts[1])
	if info, err := os.Stat(candidate); err == nil && info.IsDir() {
		return candidate, nil
	}
	// A root that is itself a bare repository is convenient for one-repository tests.
	if info, err := os.Stat(filepath.Join(s.root, "HEAD")); err == nil && !info.IsDir() {
		if _, err := os.Stat(filepath.Join(s.root, "objects")); err == nil {
			return s.root, nil
		}
	}
	return "", errors.New("repository not found")
}

func gitRepoKey(owner, repo string) (string, error) {
	owner, repo = strings.TrimSpace(owner), strings.TrimSpace(repo)
	if owner == "" || repo == "" || strings.ContainsAny(owner+repo, "/\\") || owner == "." || owner == ".." || repo == "." || repo == ".." {
		return "", errors.New("testutil: invalid git owner or repository")
	}
	return owner + "/" + strings.TrimSuffix(repo, ".git"), nil
}

func runGitService(ctx context.Context, repo, service string, advertise bool, protocol string, input io.Reader) ([]byte, error) {
	binary := "upload-pack"
	if service == "git-receive-pack" {
		binary = "receive-pack"
	}
	args := []string{binary, "--stateless-rpc"}
	if advertise {
		args = append(args, "--advertise-refs")
	}
	args = append(args, repo)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Stdin = input
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if protocol != "" {
		cmd.Env = append(os.Environ(), "GIT_PROTOCOL="+protocol)
	}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w", binary, err)
	}
	return stdout.Bytes(), nil
}
