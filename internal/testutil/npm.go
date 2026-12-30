// 注意事项：仅供离线测试使用；Registry 与 tarball 仅通过 127.0.0.1 提供，不调用外网。
package testutil

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

// NpmPackage describes the minimal package emitted by NpmRegistryServer.
// PackageJSON is merged with mandatory name/version/main fields. Files are
// placed under package/ in the generated tarball.
type NpmPackage struct {
	Name        string
	Version     string
	PackageJSON map[string]any
	Files       map[string][]byte
}

// NPMPackage is an acronym-compatible alias.
type NPMPackage = NpmPackage

// NpmRegistryServer is an offline npm registry fixture. It serves packuments
// and dynamically generated gzip tarballs from a loopback listener.
type NpmRegistryServer struct {
	listener net.Listener
	server   *http.Server
	mu       sync.RWMutex
	packages map[string]NpmPackage
	tarballs map[string][]byte
}

func NewNpmRegistryServer(pkg NpmPackage) (*NpmRegistryServer, error) {
	s := &NpmRegistryServer{packages: make(map[string]NpmPackage), tarballs: make(map[string][]byte)}
	if err := s.AddPackage(pkg); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s.listener = listener
	s.server = &http.Server{Handler: s}
	go func() { _ = s.server.Serve(listener) }()
	return s, nil
}

// NewNPMRegistry and NewNPMRegistryServer are aliases for callers using the
// conventional acronym spelling.
func NewNPMRegistry(pkg NpmPackage) (*NpmRegistryServer, error) { return NewNpmRegistryServer(pkg) }
func NewNPMRegistryServer(pkg NpmPackage) (*NpmRegistryServer, error) {
	return NewNpmRegistryServer(pkg)
}

func (s *NpmRegistryServer) AddPackage(pkg NpmPackage) error {
	pkg.Name = strings.TrimSpace(pkg.Name)
	pkg.Version = strings.TrimSpace(pkg.Version)
	if pkg.Name == "" || pkg.Version == "" || strings.ContainsAny(pkg.Name, "\\\r\n") {
		return errors.New("testutil: npm package name and version are required")
	}
	if strings.HasPrefix(pkg.Name, "@") && !strings.Contains(pkg.Name, "/") {
		return errors.New("testutil: scoped npm package requires a name")
	}
	if pkg.PackageJSON == nil {
		pkg.PackageJSON = make(map[string]any)
	} else {
		copyJSON := make(map[string]any, len(pkg.PackageJSON)+3)
		for k, v := range pkg.PackageJSON {
			copyJSON[k] = v
		}
		pkg.PackageJSON = copyJSON
	}
	pkg.PackageJSON["name"], pkg.PackageJSON["version"] = pkg.Name, pkg.Version
	if _, ok := pkg.PackageJSON["main"]; !ok {
		pkg.PackageJSON["main"] = "index.js"
	}
	if pkg.Files == nil {
		pkg.Files = map[string][]byte{}
	}
	if _, ok := pkg.Files["index.js"]; !ok {
		pkg.Files["index.js"] = []byte("module.exports = {};\n")
	}
	s.mu.Lock()
	s.packages[pkg.Name] = pkg
	delete(s.tarballs, pkg.Name)
	s.mu.Unlock()
	return nil
}

func (s *NpmRegistryServer) URL() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return "http://" + s.listener.Addr().String()
}
func (s *NpmRegistryServer) Addr() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}
func (s *NpmRegistryServer) Close() error {
	if s == nil || s.server == nil {
		return nil
	}
	return s.server.Close()
}

func (s *NpmRegistryServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name, tarball := npmPathPackage(r.URL)
	if name == "" {
		http.NotFound(w, r)
		return
	}
	s.mu.RLock()
	pkg, ok := s.packages[name]
	s.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	if tarball {
		data, err := s.tarball(pkg)
		if err != nil {
			http.Error(w, "tarball generation failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		_, _ = w.Write(data)
		return
	}
	data, err := s.packument(pkg)
	if err != nil {
		http.Error(w, "packument generation failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

func npmPathPackage(u *url.URL) (string, bool) {
	decoded, err := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/"))
	if err != nil {
		return "", false
	}
	decoded = strings.Trim(decoded, "/")
	if decoded == "" {
		return "", false
	}
	if idx := strings.Index(decoded, "/-/"); idx >= 0 {
		return strings.Trim(decoded[:idx], "/"), true
	}
	parts := strings.Split(decoded, "/")
	if strings.HasPrefix(decoded, "@") && len(parts) >= 2 {
		return parts[0] + "/" + parts[1], false
	}
	return parts[0], false
}

func (s *NpmRegistryServer) packument(pkg NpmPackage) ([]byte, error) {
	data, err := json.Marshal(pkg.PackageJSON)
	if err != nil {
		return nil, err
	}
	var version map[string]any
	if err := json.Unmarshal(data, &version); err != nil {
		return nil, err
	}
	tarballName := npmTarballName(pkg)
	tarballURL := s.URL() + "/" + pkg.Name + "/-/" + tarballName
	version["dist"] = map[string]any{"tarball": tarballURL}
	archive, err := s.tarball(pkg)
	if err != nil {
		return nil, err
	}
	sha1sum := sha1.Sum(archive)
	sha512sum := sha512.Sum512(archive)
	version["dist"].(map[string]any)["shasum"] = hex.EncodeToString(sha1sum[:])
	version["dist"].(map[string]any)["integrity"] = "sha512-" + base64.StdEncoding.EncodeToString(sha512sum[:])
	packument := map[string]any{
		"name":      pkg.Name,
		"dist-tags": map[string]string{"latest": pkg.Version},
		"versions":  map[string]any{pkg.Version: version},
	}
	return json.Marshal(packument)
}

func npmTarballName(pkg NpmPackage) string {
	name := pkg.Name
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		name = name[idx+1:]
	}
	return name + "-" + pkg.Version + ".tgz"
}

func (s *NpmRegistryServer) tarball(pkg NpmPackage) ([]byte, error) {
	s.mu.RLock()
	cached := append([]byte(nil), s.tarballs[pkg.Name]...)
	s.mu.RUnlock()
	if len(cached) > 0 {
		return cached, nil
	}
	var raw bytes.Buffer
	gz := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gz)
	manifest, err := json.Marshal(pkg.PackageJSON)
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, len(pkg.Files)+1)
	files["package.json"] = manifest
	for name, content := range pkg.Files {
		files[strings.TrimPrefix(path.Clean(name), "../")] = append([]byte(nil), content...)
	}
	for name, content := range files {
		name = strings.TrimPrefix(name, "/")
		header := &tar.Header{Name: "package/" + name, Mode: 0o644, Size: int64(len(content)), ModTime: time.Unix(0, 0).UTC()}
		if err := tw.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := tw.Write(content); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	archive := raw.Bytes()
	s.mu.Lock()
	s.tarballs[pkg.Name] = append([]byte(nil), archive...)
	s.mu.Unlock()
	return archive, nil
}

// VerifyTarball is a small helper for tests that want an equivalent assertion
// without invoking npm: it checks that package.json is present in a valid tgz.
func VerifyTarball(data []byte) (map[string]any, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tar := tar.NewReader(gz)
	for {
		h, err := tar.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Name != "package/package.json" {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(tar, 1<<20))
		if err != nil {
			return nil, err
		}
		var result map[string]any
		if err := json.Unmarshal(body, &result); err != nil {
			return nil, err
		}
		return result, nil
	}
	return nil, errors.New("testutil: package.json missing from tarball")
}
