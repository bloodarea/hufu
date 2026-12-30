// Cargo publish parsing maps upload payloads to exact crate resources.
package resource

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/bloodarea/hufu/internal/privatefile"
	"io"
	"os"
	"path"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const CargoPublishPath = "/api/v1/crates/new"
const MaxCargoPublishBytes = 16 << 20

// ParseCargoPublish validates the Cargo Web API framing. The registry's target
// crate comes from the unique top-level name and every archive entry must
// belong to its named version root. Return the original, bounded wire stream in a private temporary file. The caller owns closing/removing it.
func ParseCargoPublish(r io.Reader, length int64) (string, *os.File, error) {
	fail := func() (string, *os.File, error) { return "", nil, fmt.Errorf("invalid Cargo publish payload") }
	if r == nil || length < 9 || length > MaxCargoPublishBytes {
		return fail()
	}
	f, err := os.CreateTemp("", "hufu-cargo-*")
	if err != nil {
		return fail()
	}
	valid := false
	defer func() {
		if !valid {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err := privatefile.Harden(f); err != nil {
		return fail()
	}
	if n, err := io.Copy(f, io.LimitReader(r, length+1)); err != nil || n != length {
		return fail()
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return fail()
	}
	var word [4]byte
	if _, err = io.ReadFull(f, word[:]); err != nil {
		return fail()
	}
	m := int64(binary.LittleEndian.Uint32(word[:]))
	if m == 0 || m > 1<<20 || m > length-8 {
		return fail()
	}
	meta := make([]byte, m)
	if _, err = io.ReadFull(f, meta); err != nil {
		return fail()
	}
	if _, err = io.ReadFull(f, word[:]); err != nil {
		return fail()
	}
	n := int64(binary.LittleEndian.Uint32(word[:]))
	if n == 0 || n != length-m-8 {
		return fail()
	}
	d := json.NewDecoder(bytes.NewReader(meta))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return fail()
	}
	seen := make(map[string]bool)
	var name, version string
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return fail()
		}
		key, ok := t.(string)
		if !ok {
			return fail()
		}
		low := strings.ToLower(key)
		if seen[low] {
			return fail()
		}
		seen[low] = true
		switch key {
		case "name":
			err = d.Decode(&name)
		case "vers":
			err = d.Decode(&version)
		default:
			var raw json.RawMessage
			err = d.Decode(&raw)
		}
		if err != nil {
			return fail()
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return fail()
	}
	if _, err := d.Token(); err != io.EOF || !validCrateName(name) || !cargoArchiveVersion.MatchString(version) {
		return fail()
	}
	raw := bufio.NewReader(f)
	gz, err := gzip.NewReader(raw)
	if err != nil {
		return fail()
	}
	defer gz.Close()
	gz.Multistream(false)
	inflated := &io.LimitedReader{R: gz, N: 64 << 20}
	tr := tar.NewReader(inflated)
	root := name + "-" + version
	entries := make(map[string]bool)
	hasManifest := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || len(entries) >= 10000 {
			return fail()
		}
		entry := strings.TrimSuffix(h.Name, "/")
		if path.Clean(entry) != entry || strings.Contains(entry, "\\") || entries[entry] {
			return fail()
		}
		entries[entry] = true
		if entry == root && h.Typeflag == tar.TypeDir {
			continue
		}
		if !strings.HasPrefix(entry, root+"/") || (h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeReg) {
			return fail()
		}
		if entry == root+"/Cargo.toml" && h.Typeflag == tar.TypeReg {
			if h.Size <= 0 || h.Size > 1<<20 {
				return fail()
			}
			manifest, err := io.ReadAll(tr)
			if err != nil {
				return fail()
			}
			var crate struct {
				Package struct {
					Name    string `toml:"name"`
					Version string `toml:"version"`
				} `toml:"package"`
			}
			if toml.Unmarshal(manifest, &crate) != nil || crate.Package.Name != name || crate.Package.Version != version {
				return fail()
			}
			hasManifest = true
		}
	}
	// Verify the compressor checksum and reject a concatenated gzip member.
	if trailing, err := io.ReadAll(io.LimitReader(inflated, 1)); err != nil || len(trailing) != 0 || inflated.N == 0 || !hasManifest {
		return fail()
	}
	if _, err := raw.Peek(1); err != io.EOF {
		return fail()
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fail()
	}
	valid = true
	return name, f, nil
}
