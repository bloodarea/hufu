// Shared fixture helpers feed the registry discovery matrix through an
// authenticated tunnel session without a live network.
package runtime

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/bridge"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/bloodarea/hufu/internal/tunnel"
)

// Adapt fixture GETs to the same authenticated tunnel session as the matrix.
type discoveryForwarder struct {
	t       *testing.T
	session *tunnel.Session
}

func (f discoveryForwarder) Forward(_ context.Context, id string, r *http.Request) (*http.Response, error) {
	status, body := matrixRequest(f.t, f.session, id, r.Method, r.URL.Path, "")
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func verifyRegistryDiscovery(t *testing.T, s *tunnel.Session, driver, artifact string) {
	t.Helper()
	b, err := bridge.New(bridge.Config{ProviderID: driver, Driver: driver, TempDir: t.TempDir(), Forwarder: discoveryForwarder{t, s}, Authorizer: bridge.AuthorizeFunc(func(context.Context, string, resource.Resource, resource.Action) bool { return true })})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	index := "/packages.json"
	if driver == "nuget" {
		index = "/v3/index.json"
	}
	get := func(target string) *http.Response {
		req := httptest.NewRequest("GET", target, nil)
		req.RemoteAddr = "127.0.0.1:23456"
		w := httptest.NewRecorder()
		b.ServeHTTP(w, req)
		return w.Result()
	}
	resp := get(b.ClientURL(index))
	defer resp.Body.Close()
	var doc struct {
		Metadata  string `json:"metadata-url"`
		Resources []struct {
			ID string `json:"@id"`
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal("missing local index")
	}
	var target string
	if driver == "nuget" {
		if len(doc.Resources) != 1 {
			t.Fatal("unexpected services")
		}
		target = doc.Resources[0].ID + strings.TrimPrefix(artifact, "/v3-flatcontainer/")
	} else {
		target = strings.Replace(doc.Metadata, "%package%", "sample/pkg", 1)
	}
	if target != b.ClientURL(artifact) {
		t.Fatal("unexpected discovered package URL")
	}
	other := strings.ReplaceAll(target, "sample.package", "ungranted.package")
	if driver == "composer" {
		other = strings.Replace(target, "/sample/pkg.json", "/other/pkg.json", 1)
	}
	denied := get(other)
	denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden {
		t.Fatal("discovery expanded package access")
	}
	result := get(target)
	defer result.Body.Close()
	data, err := io.ReadAll(io.LimitReader(result.Body, 256))
	if err != nil || result.StatusCode != 200 || string(data) != "fixture-response" {
		t.Fatal("discovered package fetch through tunnel failed")
	}
}
