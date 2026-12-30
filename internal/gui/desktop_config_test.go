// Desktop configuration tests reject non-HTTPS origins, embedded credentials, URL decorations, missing shared assets, and untrusted documents; fixtures must preserve the exact-origin trust boundary.
package gui

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestDesktopConfigHTTPSAndSharedAssetsRequired(t *testing.T) {
	assets := fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("test")}}
	for _, url := range []string{"http://127.0.0.1:8443", "https://user:pass@localhost", "https://localhost/?token=bad", "https://localhost/path", "https://localhost/#fragment", "invalid"} {
		if (DesktopConfig{AdminURL: url, AssetFS: assets}).validate() == nil {
			t.Fatalf("unsafe URL accepted")
		}
	}
	if (DesktopConfig{AdminURL: "https://127.0.0.1:8443", AssetFS: assets}).validate() != nil {
		t.Fatal("valid Admin origin rejected")
	}
	if (DesktopConfig{AdminURL: "https://localhost:8443"}).validate() == nil {
		t.Fatal("missing shared assets accepted")
	}
}
func TestDesktopBridgeOnlyTrustedMainAdminDocument(t *testing.T) {
	origin := "https://127.0.0.1:8443"
	if !trustedDesktopSource(origin+"/?host=desktop", origin+"/?host=desktop", origin) {
		t.Fatal("trusted main document rejected")
	}
	for _, source := range []string{"https://evil.example/", "http://127.0.0.1:8443/", "https://127.0.0.1:8443.evil/", "https://127.0.0.1:8443/iframe", "https://user@127.0.0.1:8443/"} {
		if trustedDesktopSource(source, origin+"/", origin) {
			t.Fatal("foreign/child document trusted")
		}
	}
	script := desktopBootstrap(origin)
	for _, required := range []string{"location.origin!==origin", "window.top!==window", "body.classList.add('window')", "classList.add('win')", "data-window-action", "hufu:desktop-ready"} {
		if !strings.Contains(script, required) {
			t.Fatalf("missing bootstrap feature %s", required)
		}
	}
	// Forbidden: backend mutation/session capability crossing the bridge.
	// "password" alone is not a capability leak: external() reads u.password to
	// REJECT credential-bearing URLs.
	for _, forbidden := range []string{"api/v1", "fetch(", "XMLHttpRequest", "sessionStorage", "localStorage", "document.cookie", "kill-switch", "authorization"} {
		if strings.Contains(script, forbidden) {
			t.Fatal("privileged capability in native bootstrap")
		}
	}
}

func TestNativeBootstrapCapabilityIsScoped(t *testing.T) {
	// Synthetic fixture, deliberately never stored or rendered as a public property.
	script := desktopBootstrap("https://127.0.0.1:8443", "synthetic-grant")
	for _, required := range []string{"location.origin!==origin", "window.top!==window", "const value=grant;grant=''", "redirect:'error'", "/api/v1/auth/desktop-session", "authenticate:authenticate"} {
		if !strings.Contains(script, required) {
			t.Fatal("missing native grant restriction")
		}
	}
	for _, forbidden := range []string{"localStorage", "sessionStorage", "window.grant", "console.log", "capability="} {
		if strings.Contains(script, forbidden) {
			t.Fatal("grant is exposed outside the private bootstrap")
		}
	}
}
