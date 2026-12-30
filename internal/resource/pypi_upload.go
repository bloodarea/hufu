// PyPI legacy uploads identify the authorized project in the form body.
package resource

import (
	"errors"
	"github.com/bloodarea/hufu/internal/privatefile"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
)

const maxPyPIUpload = 64 << 20

func PyPIUploadBody(headers http.Header, body io.Reader, size int64) (Resource, *os.File, error) {
	fail := errors.New("invalid PyPI upload")
	if body == nil || size <= 0 || size > maxPyPIUpload ||
		len(headers.Values("Content-Type")) != 1 || len(headers.Values("Content-Encoding")) != 0 {
		return "", nil, fail
	}
	media, params, err := mime.ParseMediaType(headers.Get("Content-Type"))
	boundary := params["boundary"]
	if err != nil || media != "multipart/form-data" || boundary == "" || len(boundary) > 70 {
		return "", nil, fail
	}
	f, err := os.CreateTemp("", "hufu-pypi-*")
	if err != nil {
		return "", nil, fail
	}
	valid := false
	defer func() {
		if !valid {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err := privatefile.Harden(f); err != nil {
		return "", nil, fail
	}
	if _, err := io.CopyN(f, body, size); err != nil {
		return "", nil, fail
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", nil, fail
	}
	parts := multipart.NewReader(f, boundary)
	var project, filename, action, version string
	seen := map[string]bool{}
	for count := 0; ; count++ {
		part, err := parts.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil || count >= 256 || len(part.Header.Values("Content-Disposition")) != 1 || len(part.Header.Values("Content-Transfer-Encoding")) != 0 {
			return "", nil, fail
		}
		disposition, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		field, file := params["name"], params["filename"]
		if err != nil || disposition != "form-data" || field == "" ||
			strings.ToLower(field) != field || strings.ContainsAny(field, "[]") ||
			(file != "" && field != "content" && field != "gpg_signature") {
			return "", nil, fail
		}
		switch field {
		case "name", ":action", "protocol_version", "content":
			if seen[field] {
				return "", nil, fail
			}
			seen[field] = true
		}
		switch field {
		case "name", ":action", "protocol_version":
			value, err := io.ReadAll(io.LimitReader(part, 513))
			if err != nil || len(value) > 512 {
				return "", nil, fail
			}
			switch field {
			case "name":
				var ok bool
				project, ok = pypiProject(string(value))
				if !ok || strings.ContainsAny(string(value[:1])+string(value[len(value)-1:]), "-_.") {
					return "", nil, fail
				}
			case ":action":
				action = string(value)
			case "protocol_version":
				version = string(value)
			}
		case "content":
			if file == "" || file != part.FileName() || strings.ContainsAny(file, "\\/") {
				return "", nil, fail
			}
			filename = strings.ToLower(file)
			n, err := io.Copy(io.Discard, part)
			if err != nil || n == 0 {
				return "", nil, fail
			}
		}
	}
	if project == "" || action != "file_upload" || version != "1" ||
		!pypiProjectDistribution(project, filename) {
		return "", nil, fail
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", nil, fail
	}
	valid = true
	return Resource(project), f, nil
}

func pypiProjectDistribution(project, filename string) bool {
	if strings.HasSuffix(filename, ".whl") {
		return pypiProjectWheel(project, filename)
	}
	for _, suffix := range []string{".tar.gz", ".zip"} {
		stem, ok := strings.CutSuffix(filename, suffix)
		if !ok {
			continue
		}
		name, version, ok := strings.Cut(stem, "-")
		canonical, named := pypiProject(name)
		return ok && named && canonical == project && validSegment(version) &&
			version[0] >= '0' && version[0] <= '9'
	}
	return false
}
