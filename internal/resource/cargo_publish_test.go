// Cargo publish tests cover crate identity extraction from payloads.
package resource

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"testing"
)

func TestCargoPublishPayloadIdentifiesExactCrate(t *testing.T) {
	makeBody := func(meta, entry, manifest string) []byte {
		t.Helper()
		var archive, wire bytes.Buffer
		gz := gzip.NewWriter(&archive)
		tw := tar.NewWriter(gz)
		if err := tw.WriteHeader(&tar.Header{Name: entry, Mode: 0644, Size: int64(len(manifest))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, manifest); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&wire, binary.LittleEndian, uint32(len(meta))); err != nil {
			t.Fatal(err)
		}
		wire.WriteString(meta)
		if err := binary.Write(&wire, binary.LittleEndian, uint32(archive.Len())); err != nil {
			t.Fatal(err)
		}
		wire.Write(archive.Bytes())
		return wire.Bytes()
	}
	const meta = `{"name":"serde","vers":"1.0.0"}`
	const entry = "serde-1.0.0/Cargo.toml"
	const manifest = "[package]\nname = \"serde\"\nversion = \"1.0.0\"\n"
	valid := makeBody(meta, entry, manifest)
	if name, wire, err := ParseCargoPublish(bytes.NewReader(valid), int64(len(valid))); err != nil || name != "serde" || !bytes.Equal(wire, valid) {
		t.Fatal("valid scoped publish rejected", err)
	}
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"duplicate name", makeBody(`{"name":"serde","Name":"other","vers":"1.0.0"}`, entry, manifest)},
		{"different root", makeBody(meta, "other-1.0.0/Cargo.toml", manifest)},
		{"different crate", makeBody(meta, entry, "[package]\nname='other'\nversion='1.0.0'\n")},
		{"different version", makeBody(meta, entry, "[package]\nname='serde'\nversion='2.0.0'\n")},
		{"traversal", makeBody(meta, "serde-1.0.0/../Cargo.toml", manifest)},
		{"trailer", append(bytes.Clone(valid), 0)},
		{"truncated", valid[:len(valid)-1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParseCargoPublish(bytes.NewReader(tc.body), int64(len(tc.body))); err == nil {
				t.Fatal("accepted ambiguous upload")
			}
		})
	}
}
