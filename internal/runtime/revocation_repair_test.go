// Revocation tests drive the real tunnel against a synthetic upstream and assert in-flight cancellation.
package runtime

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
)

func TestRealTunnelLifecycleInterruptsUpstream(t *testing.T) {
	for _, mode := range []string{"pause", "revoke", "kill"} {
		t.Run(mode, func(t *testing.T) {
			entered, canceled := make(chan struct{}), make(chan struct{})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				close(entered)
				<-req.Context().Done()
				close(canceled)
			}))
			defer upstream.Close()
			r := verificationRuntime(t, true)
			d := verificationDevice(t)
			fp, _ := d.Fingerprint()
			if _, err := r.db.Exec(`INSERT INTO devices(id,name,pubkey_ed25519,fingerprint,created_at) VALUES('real-flow','real-flow',?,?,?)`, d.Public(), fp, time.Now().Unix()); err != nil {
				t.Fatal(err)
			}
			if _, err := r.db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('registry','registry','registry',?,'{"allow_private_network":true}',0,0)`, upstream.URL); err != nil {
				t.Fatal(err)
			}
			setProviderTestCredential(t, r, "registry", credentialTestValue(t))
			if _, err := r.db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('policy','real-flow','registry','@test/pkg','["npm:install"]','proxy',0,0)`); err != nil {
				t.Fatal(err)
			}
			s, err := tunnelTestSession(t, r, d)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			stream, err := s.OpenProxy(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			if err := protocol.WriteProxyRequest(stream, protocol.ProxyRequest{ProviderID: "registry", Method: "GET", NormalizedPath: "/@test/pkg", Headers: map[string][]string{"Content-Length": {"0"}}}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("upstream not reached")
			}
			switch mode {
			case "pause":
				err = r.credentialService.Pause(ctx, "real-flow")
			case "revoke":
				err = r.credentialService.Revoke(ctx, "real-flow")
			case "kill":
				err = r.persistKillSwitch(ctx, true)
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-canceled:
			case <-ctx.Done():
				t.Fatal("upstream not canceled")
			}
			if mode != "kill" {
				select {
				case <-s.Done():
				case <-ctx.Done():
					t.Fatal("device tunnel not closed")
				}
			}
		})
	}
}
