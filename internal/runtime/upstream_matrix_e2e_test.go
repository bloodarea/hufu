// Registry compatibility matrix through a real Hufu runtime, authenticated
// tunnel and loopback-only upstream. This is not a native package client test.
package runtime

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/tunnel"
)

func TestRegistryMatrixThroughTunnel(t *testing.T) {
	type spec struct {
		driver, res, path, read, write, unavailableMethod, unavailablePath string
	}
	for _, tc := range []spec{
		{"cargo", "serde", "/se/rd/serde", "cargo:fetch", "", "GET", "/config.json"},
		{"maven", "com.example:app", "/com/example/app/1.0/app-1.0.jar", "maven:fetch", "maven:deploy", "", ""},
		{"nuget", "sample.package", "/v3-flatcontainer/sample.package/1.0.0/sample.package.1.0.0.nupkg", "nuget:fetch", "nuget:push", "GET", "/v3/index.json"},
		{"gems", "sample", "/gems/sample-1.0.0.gem", "gems:fetch", "gems:push", "POST", "/api/v1/gems"},
		{"composer", "sample/pkg", "/p2/sample/pkg.json", "composer:fetch", "", "GET", "/packages.json"},
		{"hex", "sample", "/tarballs/sample-1.0.0.tar", "hex:fetch", "", "GET", "/versions"},
	} {
		t.Run(tc.driver, func(t *testing.T) {
			c := newAdminWireClient(t)
			c.step(t, true)
			r := c.r
			d := credentialTestDevice(t, r)
			token := credentialTestValue(t)
			expectedUser := "hufu-token"
			credential := token
			if tc.driver == "maven" {
				expectedUser = "fixture-reader@example.test"
				credential = wireJSON(t, map[string]string{"username": expectedUser, "token": token})
			}
			var reads, writes atomic.Int32
			var invalid atomic.Bool
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				valid := req.URL.Path == tc.path
				switch tc.driver {
				case "hex":
					valid = valid && req.Header.Get("X-Hex-Api-Key") == token && req.Header.Get("Authorization") == ""
				case "cargo":
					valid = valid && req.Header.Get("Authorization") == token
				case "composer":
					valid = valid && req.Header.Get("Authorization") == "Bearer "+token
				default:
					user, pass, ok := req.BasicAuth()
					valid = valid && ok && user == expectedUser && pass == token
				}
				if req.Method == http.MethodGet {
					reads.Add(1)
				} else {
					writes.Add(1)
					body, err := io.ReadAll(io.LimitReader(req.Body, 10))
					valid = valid && err == nil && string(body) == "artifact"
				}
				if !valid {
					invalid.Store(true)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, "fixture-response")
			}))
			defer up.Close()
			credentialTestProvider(t, r, tc.driver, "registry", up.URL, `{"allow_private_network":true,"driver":"`+tc.driver+`"}`)
			setProviderTestCredential(t, r, tc.driver, credential)
			policy := c.call(t, http.MethodPost, "/api/v1/policies", wireJSON(t, map[string]any{
				"device_id": "credential-device", "provider_id": tc.driver, "resource_pattern": tc.res,
				"actions": []string{tc.read}, "route_mode": "proxy", "max_ttl_sec": 90, "enabled": true,
			}), http.StatusCreated)
			policyID := wireID(t, policy)
			if err := r.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			s, err := tunnelTestSession(t, r, d)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			status, data := matrixRequest(t, s, tc.driver, http.MethodGet, tc.path, "")
			if status != http.StatusOK || data != "fixture-response" || reads.Load() != 1 || invalid.Load() {
				decision, decisionErr := r.Authorize(t.Context(), authz.Request{DeviceID: "credential-device", ProviderID: tc.driver, RawPath: tc.path, Method: http.MethodGet})
				t.Logf("policy resulting resource=%q decision=%v reason=%s error=%v", decision.Resource, decision.Allowed, decision.Reason, decisionErr)
				t.Fatalf("scoped read failed: HTTP %d, response=%t, upstream reads=%d, invalid=%t", status, data == "fixture-response", reads.Load(), invalid.Load())
			}
			if tc.driver == "nuget" || tc.driver == "composer" {
				verifyRegistryDiscovery(t, s, tc.driver, tc.path)
			}
			status, _ = matrixRequest(t, s, tc.driver, http.MethodPut, tc.path, "artifact")
			if status != http.StatusForbidden || writes.Load() != 0 {
				t.Fatal("read-only policy forwarded a write")
			}
			if tc.write != "" {
				if _, err := r.db.Exec(`UPDATE policies SET actions_json=? WHERE id=?`, `["`+tc.read+`","`+tc.write+`"]`, policyID); err != nil {
					t.Fatal(err)
				}
				status, data = matrixRequest(t, s, tc.driver, http.MethodPut, tc.path, "artifact")
				if status != http.StatusOK || data != "fixture-response" || writes.Load() != 1 || invalid.Load() {
					t.Fatal("authorized path-specific fixture write failed")
				}
			}
			if tc.unavailablePath != "" {
				n := reads.Load() + writes.Load()
				status, _ = matrixRequest(t, s, tc.driver, tc.unavailableMethod, tc.unavailablePath, "")
				if status != http.StatusForbidden || reads.Load()+writes.Load() != n {
					t.Fatal("unsupported upstream operation reached fixture")
				}
			}
			t.Logf("%s fixture reads=%d writes=%d; unsupported=%s", tc.driver, reads.Load(), writes.Load(), tc.unavailablePath)
		})
	}
}

func matrixRequest(t *testing.T, s *tunnel.Session, id, method, path, payload string) (int, string) {
	t.Helper()
	stream, err := s.OpenProxy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(6 * time.Second))
	contentLen := "0"
	if payload != "" {
		contentLen = "8"
	}
	err = protocol.WriteProxyRequest(stream, protocol.ProxyRequest{ProviderID: id, Method: method, NormalizedPath: path, Headers: map[string][]string{"Content-Length": {contentLen}}})
	if err != nil {
		t.Fatal(err)
	}
	if payload != "" {
		if _, err := io.Copy(stream, strings.NewReader(payload)); err != nil {
			t.Fatal(err)
		}
	}
	response, err := protocol.ReadProxyResponse(stream)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, ""
	}
	out, err := io.ReadAll(io.LimitReader(newChunkedBody(stream), 256))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(out)
}
