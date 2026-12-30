// Native Cargo tests cover crate discovery and archive rewriting through the bridge.
package bridge

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCargoNativeDiscoveryAndArchive(t *testing.T) {
	var hits atomic.Uint64
	b, _ := newDriverBridge(t, "cargo", &hits, false)
	contents, err := os.ReadFile(b.CargoConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "sparse+"+b.ClientURL("/")) {
		t.Fatal("missing loopback sparse registry")
	}
	resp, err := http.Get(b.ClientURL("/config.json"))
	if err != nil {
		t.Fatal("discovery request failed")
	}
	defer resp.Body.Close()
	var cfg struct{ DL string }
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&cfg) != nil || hits.Load() != 0 || cfg.DL != b.ClientURL("/crates/{crate}/{crate}-{version}.crate") {
		t.Fatal("invalid sparse discovery")
	}
	for _, u := range []string{b.ClientURL("/se/rd/serde"), strings.NewReplacer("{crate}", "serde", "{version}", "1.0.0").Replace(cfg.DL)} {
		r, err := http.Get(u)
		if err != nil {
			t.Fatal("bridge request failed")
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("bridge status %d", r.StatusCode)
		}
	}
	if hits.Load() != 2 {
		t.Fatal("index and archive not both forwarded")
	}
}
