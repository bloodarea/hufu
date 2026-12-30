// manifest.go validates a release package before any installed file can be replaced.
// Only explicit distribution paths are accepted; data, live config and launchers are never updated.
package update

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bloodarea/hufu/internal/version"
)

const (
	maxZip       = 200 << 20
	maxTotal     = 512 << 20
	maxFile      = 256 << 20
	maxMeta      = 64 << 10
	desktopExe   = "hufud-desktop.exe"
	helperName   = "runtime/hufu-updater.exe"
	manifestName = "version.json"
)

type Manifest struct {
	Product            string            `json:"product"`
	Version            string            `json:"version"`
	Platform           string            `json:"platform"`
	Edition            string            `json:"edition"`
	Channel            string            `json:"channel"`
	DataVersion        int               `json:"dataVersion"`
	MinLauncherVersion string            `json:"minLauncherVersion"`
	Files              map[string]string `json:"files"`
	Replace            []string          `json:"replace"`
}

func packageName(v string) string { return "hufu-" + v + "-windows-desktop-amd64.zip" }

// DistPath permits only product-owned distribution content, not arbitrary files.
func DistPath(n string) bool {
	if n == "" || path.Clean(n) != n || strings.HasPrefix(n, "/") || strings.ContainsAny(n, "\\:<>\"|?*\x00") {
		return false
	}
	for _, part := range strings.Split(n, "/") {
		if part == "." || part == ".." || strings.TrimRight(part, " .") != part || strings.HasPrefix(part, ".") {
			return false
		}
		stem := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || (len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9') {
			return false
		}
	}
	switch n {
	case desktopExe, "hufu.exe", helperName, "runtime/hufu-cli-core.dll", "runtime/hufu-desktop-core.dll", "runtime/dependencies.txt", "resources/web/index.html", "resources/icons/hufu-desktop.ico", "resources/icons/hufu-desktop.png", "resources/icons/hufu-cli.ico", "resources/icons/hufu-cli.png", "config/hufu.env.example", "docs/INSTALL.md", "docs/README.zh.md", "agent-skill/README.md", "agent-skill/SKILL.md", "agent-skill/cli-contract.tsv", "agent-skill/commands.md", "agent-skill/json-output.md", "agent-skill/safety.md", "distribution.json", "README.md", manifestName:
		return true
	}
	return strings.HasPrefix(n, "resources/web/assets/") || strings.HasPrefix(n, "agent-skill/examples/")
}
func replaceable(n string) bool {
	return DistPath(n) && n != desktopExe && n != "hufu.exe" && n != helperName && n != "config/hufu.env.example" && n != manifestName
}
func validHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func (m Manifest) validate(target string, schema int) error {
	if m.Product != "Hufu" || m.Version != target || m.Platform != "windows-amd64" || m.Edition != "windows" || m.DataVersion != schema {
		return errors.New("update_manifest_incompatible")
	}
	if _, e := version.Parse(target); e != nil {
		return errors.New("update_manifest_invalid")
	}
	channel, e := version.Channel(target)
	if e != nil || channel != m.Channel {
		return errors.New("update_manifest_invalid")
	}
	c, e := version.Compare(m.MinLauncherVersion, version.LauncherVersion)
	if e != nil || c > 0 {
		return errors.New("update_launcher_incompatible")
	}
	if len(m.Files) == 0 || len(m.Files) > 10000 {
		return errors.New("update_manifest_invalid")
	}
	seen := map[string]bool{}
	for n, h := range m.Files {
		folded := strings.ToLower(n)
		if n == manifestName || !DistPath(n) || !validHash(h) || seen[folded] {
			return errors.New("update_manifest_invalid")
		}
		seen[folded] = true
	}
	for _, n := range []string{desktopExe, "hufu.exe", helperName, "runtime/hufu-cli-core.dll", "runtime/hufu-desktop-core.dll", "resources/web/index.html", "distribution.json"} {
		if m.Files[n] == "" {
			return errors.New("update_manifest_invalid")
		}
	}
	replaces := map[string]bool{}
	for _, n := range m.Replace {
		if !replaceable(n) || m.Files[n] == "" || replaces[n] {
			return errors.New("update_manifest_invalid")
		}
		replaces[n] = true
	}
	for n := range m.Files {
		if replaceable(n) != replaces[n] {
			return errors.New("update_manifest_invalid")
		}
	}
	return nil
}
func readBounded(r io.Reader, n int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, n+1))
	if e != nil || int64(len(b)) > n {
		return nil, errors.New("update_size_limit")
	}
	return b, nil
}
func readManifest(p string) (Manifest, error) {
	var m Manifest
	f, e := os.Open(p)
	if e != nil {
		return m, e
	}
	defer f.Close()
	b, e := readBounded(f, maxMeta)
	if e != nil {
		return m, e
	}
	e = json.Unmarshal(b, &m)
	return m, e
}
func hashFile(p string) (string, error) {
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, maxFile+1))
	if e != nil || n > maxFile {
		return "", errors.New("update_size_limit")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func safePath(root, n string) (string, error) {
	if !DistPath(n) {
		return "", errors.New("update_path_unsafe")
	}
	p := root
	for _, part := range strings.Split(n, "/") {
		p = filepath.Join(p, part)
		if fi, e := os.Lstat(p); e == nil {
			if isReparse(p, fi) {
				return "", errors.New("update_path_unsafe")
			}
		} else if !os.IsNotExist(e) {
			return "", e
		}
	}
	return p, nil
}
func extract(zipPath, dir, target string, schema int) (Manifest, error) {
	var m Manifest
	z, e := zip.OpenReader(zipPath)
	if e != nil {
		return m, e
	}
	defer z.Close()
	if len(z.File) == 0 || len(z.File) > 10001 {
		return m, errors.New("update_entry_limit")
	}
	prefix := strings.TrimSuffix(packageName(target), ".zip") + "/"
	all := map[string]*zip.File{}
	seen := map[string]bool{}
	var total uint64
	for _, f := range z.File {
		if !strings.HasPrefix(f.Name, prefix) || !f.Mode().IsRegular() {
			return m, errors.New("update_package_unsafe")
		}
		n := strings.TrimPrefix(f.Name, prefix)
		if !DistPath(n) || seen[strings.ToLower(n)] || f.UncompressedSize64 > maxFile || f.UncompressedSize64 == 0 {
			return m, errors.New("update_package_unsafe")
		}
		total += f.UncompressedSize64
		if total > maxTotal {
			return m, errors.New("update_size_limit")
		}
		seen[strings.ToLower(n)] = true
		all[n] = f
	}
	f := all[manifestName]
	if f == nil {
		return m, errors.New("update_manifest_missing")
	}
	r, e := f.Open()
	if e != nil {
		return m, e
	}
	b, e := readBounded(r, maxMeta)
	_ = r.Close()
	if e != nil {
		return m, e
	}
	if json.Unmarshal(b, &m) != nil {
		return m, errors.New("update_manifest_invalid")
	}
	if e = m.validate(target, schema); e != nil {
		return m, e
	}
	if len(all) != len(m.Files)+1 {
		return m, errors.New("update_manifest_mismatch")
	}
	for n, h := range m.Files {
		f := all[n]
		if f == nil {
			return m, errors.New("update_manifest_mismatch")
		}
		dst, e := safePath(dir, n)
		if e != nil {
			return m, e
		}
		if e = os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
			return m, e
		}
		src, e := f.Open()
		if e != nil {
			return m, e
		}
		out, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			src.Close()
			return m, e
		}
		sum := sha256.New()
		count, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(src, int64(f.UncompressedSize64)+1))
		closeE := out.Close()
		_ = src.Close()
		if err != nil || closeE != nil || count != int64(f.UncompressedSize64) || hex.EncodeToString(sum.Sum(nil)) != h {
			return m, errors.New("update_checksum_failed")
		}
	}
	if e = os.WriteFile(filepath.Join(dir, manifestName), b, 0600); e != nil {
		return m, e
	}
	return m, nil
}
func verifyFiles(root string, m Manifest, paths []string) error {
	for _, n := range paths {
		p, e := safePath(root, n)
		if e != nil {
			return e
		}
		h, e := hashFile(p)
		if e != nil || h != m.Files[n] {
			return fmt.Errorf("update_file_mismatch: %s", n)
		}
	}
	return nil
}
func keys(m map[string]string) []string {
	a := make([]string, 0, len(m))
	for n := range m {
		a = append(a, n)
	}
	return a
}
