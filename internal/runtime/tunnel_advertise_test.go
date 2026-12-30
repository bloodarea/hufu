// The access code must carry a reachable address, never a wildcard bind.
package runtime

import "testing"

func TestConcreteTunnelAddrReplacesWildcard(t *testing.T) {
	for _, raw := range []string{":9443", "0.0.0.0:9443", "[::]:9443"} {
		if got := concreteTunnelAddr(raw); got != "127.0.0.1:9443" {
			t.Fatalf("concreteTunnelAddr(%q)=%q", raw, got)
		}
	}
	if got := concreteTunnelAddr("10.1.2.3:9443"); got != "10.1.2.3:9443" {
		t.Fatalf("explicit host changed to %q", got)
	}
	if _, err := parseAdvertisedAddr("https://hufu.example.test:9443"); err == nil {
		t.Fatal("a URL with a scheme must not become an advertised address")
	}
	if _, err := parseAdvertisedAddr("hufu.example.test"); err == nil {
		t.Fatal("a bare host must be refused")
	}
}
