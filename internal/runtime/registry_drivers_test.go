// Tests that a newly added registry driver is wired everywhere a request must
// pass: policy action validation, credential scheme and the driver allowlist. A
// driver that resolves paths but is missing one of these is unusable, so each is
// checked against the real implementation rather than a copy of its logic.
package runtime

import (
	"testing"

	"github.com/bloodarea/hufu/internal/resource"
)

// Every driver must accept exactly its own verbs and refuse another ecosystem's
// verbs; a shared grant would let one registry reach another.
func TestNewDriversAcceptOnlyTheirOwnActions(t *testing.T) {
	cases := []struct {
		driver string
		read   string
		write  string
	}{
		{"maven", string(resource.MavenFetch), string(resource.MavenDeploy)},
		{"nuget", string(resource.NuGetFetch), string(resource.NuGetPush)},
		{"gems", string(resource.GemsFetch), string(resource.GemsPush)},
		{"composer", string(resource.ComposerFetch), ""},
		{"hex", string(resource.HexFetch), ""},
	}
	for _, tc := range cases {
		if !validActionFor("registry", tc.driver, tc.read) {
			t.Fatalf("%s: read verb %q was refused", tc.driver, tc.read)
		}
		if tc.write != "" && !validActionFor("registry", tc.driver, tc.write) {
			t.Fatalf("%s: write verb %q was refused", tc.driver, tc.write)
		}
		for _, foreign := range []string{string(resource.PyPIFetch), string(resource.NPMInstall), string(resource.OCIPull)} {
			if validActionFor("registry", tc.driver, foreign) {
				t.Fatalf("%s accepted the foreign verb %q", tc.driver, foreign)
			}
		}
	}
}

// A read-only mirror must refuse a write verb outright, so no policy can grant
// one that has no meaningful effect.
func TestReadOnlyDriversRefuseWriteActions(t *testing.T) {
	for _, driver := range []string{"composer", "hex"} {
		for _, write := range []string{string(resource.MavenDeploy), string(resource.NuGetPush), string(resource.GemsPush)} {
			if validActionFor("registry", driver, write) {
				t.Fatalf("%s accepted the write verb %q", driver, write)
			}
		}
	}
}

// The driver allowlist must admit every driver the resolver understands,
// otherwise a provider cannot be created for it at all.
func TestValidRegistryDriverCoversResolvers(t *testing.T) {
	for _, driver := range []string{"npm", "pypi", "cargo", "oci", "maven", "nuget", "gems", "composer", "hex"} {
		if !validRegistryDriver(driver) {
			t.Fatalf("driver %q is not admitted by provider config", driver)
		}
	}
	if validRegistryDriver("maven2") {
		t.Fatalf("an unknown driver was admitted")
	}
}

// The credential builder must produce the scheme each ecosystem expects. This
// calls the real function, so a change to the production switch shows up here.
func TestNewDriversChooseTheirCredentialScheme(t *testing.T) {
	for _, driver := range []string{"maven", "nuget", "gems"} {
		row := providerCredentialRow{
			kind: "registry", base: "https://repo.example.test", status: "active",
			config: providerRuntimeConfig{Driver: driver},
		}
		cfg, authorization, err := registryCredential(row, "secret-token", "", "", resource.MavenFetch, nil)
		if err != nil {
			t.Fatalf("%s: %v", driver, err)
		}
		if cfg.BaseURL != "https://repo.example.test" {
			t.Fatalf("%s: base URL was not carried: %q", driver, cfg.BaseURL)
		}
		if len(authorization) < 6 || authorization[:6] != "Basic " {
			t.Fatalf("%s: authorization = %q, want a Basic scheme", driver, authorization)
		}
	}

	// Hex names its own header and must suppress Authorization entirely.
	row := providerCredentialRow{
		kind: "registry", base: "https://repo.hex.pm", status: "active",
		config: providerRuntimeConfig{Driver: "hex"},
	}
	cfg, authorization, err := registryCredential(row, "hex-api-key", "", "", resource.HexFetch, nil)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	if authorization != "" {
		t.Fatalf("hex must not send an Authorization value, got %q", authorization)
	}
	values, present := cfg.ExtraHeaders["X-Hex-Api-Key"]
	if !present || len(values) != 1 || values[0] != "hex-api-key" {
		t.Fatalf("hex key header = %v", cfg.ExtraHeaders)
	}
	// A nil entry removes the header rather than emptying it.
	if extra, present := cfg.ExtraHeaders["Authorization"]; !present || extra != nil {
		t.Fatalf("Authorization was not explicitly suppressed: %v", cfg.ExtraHeaders)
	}
}

// Cargo carries a bare token, not a Bearer scheme; this pins that so a future
// edit cannot quietly turn it into Bearer.
func TestCargoCredentialStaysBare(t *testing.T) {
	row := providerCredentialRow{
		kind: "registry", base: "https://index.crates.io", status: "active",
		config: providerRuntimeConfig{Driver: "cargo"},
	}
	_, authorization, err := registryCredential(row, "cargo-token", "", "", resource.CargoFetch, nil)
	if err != nil {
		t.Fatalf("cargo: %v", err)
	}
	if authorization != "cargo-token" {
		t.Fatalf("cargo authorization = %q, want the bare token", authorization)
	}
}

// A username carrying a colon would change the decoded Basic credential, so the
// builder must refuse it. This is the shape an operator could type by mistake.
func TestBasicCredentialRefusesColonInUsername(t *testing.T) {
	for _, driver := range []string{"maven", "nuget", "gems"} {
		row := providerCredentialRow{
			kind: "registry", base: "https://repo.example.test", status: "active",
			config: providerRuntimeConfig{Driver: driver, Username: "a:b"},
		}
		if _, _, err := registryCredential(row, "secret-token", "a:b", "", resource.MavenFetch, nil); err == nil {
			t.Fatalf("%s accepted a username containing a colon", driver)
		}
	}
}

// A driver with no explicit scheme falls back to Bearer rather than silently
// borrowing another ecosystem's header.
func TestUnlistedRegistryDriverUsesBearer(t *testing.T) {
	row := providerCredentialRow{
		kind: "registry", base: "https://repo.example.test", status: "active",
		config: providerRuntimeConfig{Driver: "pypi"},
	}
	_, authorization, err := registryCredential(row, "tok", "", "", resource.PyPIFetch, nil)
	if err != nil {
		t.Fatalf("pypi: %v", err)
	}
	if authorization != "Bearer tok" {
		t.Fatalf("pypi authorization = %q, want Bearer", authorization)
	}
}
