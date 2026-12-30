// PyPI upload tests cover multipart project boundary checks.
package resource

import (
	"bytes"
	"github.com/bloodarea/hufu/internal/privatefile"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"testing"
)

func TestPyPIUploadMultipartProjectBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, archive, second string
		allow                 bool
	}{
		{"demo_project", "demo_project-1.0-py3-none-any.whl", "", true},
		{"demo_project", "demo_project-1.0.tar.gz", "", true},
		{"demo_project", "other_project-1.0-py3-none-any.whl", "", false},
		{"demo_project", "demo_project-1.0-py3-none-any.whl", "other", false},
		{"demo_project", "../demo_project-1.0-py3-none-any.whl", "", false},
		{"", "demo_project-1.0-py3-none-any.whl", "", false},
	} {
		t.Run(tc.name+" "+tc.archive+" "+tc.second, func(t *testing.T) {
			var b bytes.Buffer
			w := multipart.NewWriter(&b)
			for k, v := range map[string]string{"name": tc.name, ":action": "file_upload", "protocol_version": "1"} {
				if err := w.WriteField(k, v); err != nil {
					t.Fatal(err)
				}
			}
			p, err := w.CreateFormFile("content", tc.archive)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(p, "not a live distribution"); err != nil {
				t.Fatal(err)
			}
			if tc.second != "" {
				if err := w.WriteField("name", tc.second); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			project, f, err := PyPIUploadBody(http.Header{"Content-Type": {w.FormDataContentType()}}, bytes.NewReader(b.Bytes()), int64(b.Len()))
			if tc.allow {
				if err != nil || project != "demo-project" || f == nil {
					t.Fatalf("valid body refused: project=%q err=%v", project, err)
				}
				defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
				if err := privatefile.Verify(f.Name()); err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(f)
				if err != nil || !bytes.Equal(data, b.Bytes()) {
					t.Fatal("original multipart body lost")
				}
			} else if err == nil || project != "" || f != nil {
				t.Fatal("invalid body accepted")
			}
		})
	}
}

func TestPyPIUploadReadFailureRemovesPrivateSpool(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TEMP", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TMPDIR", dir)
	_, file, err := PyPIUploadBody(http.Header{"Content-Type": {"multipart/form-data; boundary=fixture"}}, bytes.NewReader([]byte("truncated")), 64)
	if err == nil || file != nil {
		t.Fatal("incomplete upload accepted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("temporary upload not removed: %v", err)
	}
}
