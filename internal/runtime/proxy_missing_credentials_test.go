// Missing provider credentials are a local source failure, independent of framing.
// The test uses no upstream secret and proves that no outbound request is attempted.
package runtime

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/bloodarea/hufu/internal/protocol"
)

func TestProxyWithoutCredentialFailsClosed(t *testing.T) {
	r := verificationRuntime(t, true)
	d := credentialTestDevice(t, r)
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer upstream.Close()
	credentialTestProvider(t, r, "empty", "registry", upstream.URL, `{"allow_private_network":true}`)
	credentialTestPolicy(t, r, "empty", "@test/pkg", `["npm:install"]`, "proxy")
	s, err := tunnelTestSession(t, r, d)
	if err != nil {
		t.Fatal(err)
	}
	response := credentialProxyRequest(t, s, "empty", "/@test/pkg", "GET", nil)
	if response.Error != protocol.ErrSourceError || response.StatusCode != 502 || hits.Load() != 0 {
		t.Fatal("missing credentials did not stop before upstream")
	}
	t.Log("SOURCE_ERROR HTTP 502; upstream hits=0")
}
