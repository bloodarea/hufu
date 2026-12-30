// Tests that an operator can approve a registry token service, and that a value
// which could widen the approval is refused. The token host is the one setting
// that decides where a PAT may be sent, so its parsing is tested directly.
package runtime

import (
	"encoding/json"
	"testing"
)

func TestRegistryConfigAcceptsOCIWithTokenHosts(t *testing.T) {
	raw := json.RawMessage(`{"driver":"oci","token_hosts":["auth.docker.io","ghcr.io"]}`)
	cfg, ok := parseAdminProviderConfig("registry", "https://registry-1.docker.io", raw)
	if !ok {
		t.Fatalf("a valid oci config was refused")
	}
	if cfg.Driver != "oci" {
		t.Fatalf("driver = %q", cfg.Driver)
	}
	if len(cfg.TokenHosts) != 2 || cfg.TokenHosts[0] != "auth.docker.io" {
		t.Fatalf("token hosts = %v", cfg.TokenHosts)
	}
}

func TestRegistryConfigRefusesTokenHostsForNonOCIDriver(t *testing.T) {
	raw := json.RawMessage(`{"driver":"npm","token_hosts":["auth.docker.io"]}`)
	if _, ok := parseAdminProviderConfig("registry", "https://registry.npmjs.org", raw); ok {
		t.Fatalf("token_hosts was accepted for a driver that cannot exchange tokens")
	}
}

func TestRegistryConfigRefusesUnknownKey(t *testing.T) {
	raw := json.RawMessage(`{"driver":"oci","token_host":"auth.docker.io"}`)
	if _, ok := parseAdminProviderConfig("registry", "https://registry-1.docker.io", raw); ok {
		t.Fatalf("a misspelled key was accepted")
	}
}

// A wildcard or a path would turn an exact-match approval into something wider,
// so those shapes must not parse.
func TestRegistryConfigRefusesLooseningTokenHosts(t *testing.T) {
	for _, host := range []string{
		"",
		"*.docker.io",
		"auth.docker.io/extra",
		"auth.docker.io?x=1",
		"user@auth.docker.io",
		".docker.io",
		"auth.docker.io.",
		"a..b",
		"auth docker.io",
	} {
		raw, err := json.Marshal(map[string]any{"driver": "oci", "token_hosts": []string{host}})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, ok := parseAdminProviderConfig("registry", "https://registry-1.docker.io", raw); ok {
			t.Fatalf("token host %q was accepted but must be refused", host)
		}
	}
}
