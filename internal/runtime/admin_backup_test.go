// Restore-upload regressions use synthetic files to verify private permissions, bounds and cleanup.
package runtime

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bloodarea/hufu/internal/identity"
)

func TestStageRestoreUploadPrivateAndBounded(t *testing.T) {
	valid := append([]byte("SQLite format 3\x00"), bytes.Repeat([]byte{42}, 64)...)
	for _, tc := range []struct {
		name  string
		body  []byte
		limit int64
		valid bool
	}{
		{"exact", valid, int64(len(valid)), true},
		{"excess", valid, int64(len(valid) - 1), false},
		{"short", valid[:8], int64(len(valid)), false},
		{"foreign", []byte("not a sqlite database file"), int64(len(valid)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snapshot.db")
			err := stageRestoreUpload(path, bytes.NewReader(tc.body), tc.limit)
			if !tc.valid {
				if !errors.Is(err, errInvalidRestoreUpload) {
					t.Fatalf("invalid upload: %v", err)
				}
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("invalid upload left a file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := identity.CheckOwnerOnlyFile(f); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(f)
			if err != nil || !bytes.Equal(got, tc.body) {
				t.Fatal("upload bytes changed")
			}
		})
	}
}
