// Only a bounded connect-code alphabet may become a QR image.
package runtime

import "testing"

func TestAccessCodeRejectsUnexpectedCharacters(t *testing.T) {
	for _, code := range []string{"", "HU1", "HU1-abc\u0007", "hu1/$(rm -rf)", "HU1-" + string(make([]byte, 8))} {
		if validAccessCode(code) {
			t.Fatalf("access code %q should be refused", code)
		}
	}
	if !validAccessCode("HU1-ABCDEFGH-127.0.0.1:9443-sha256:abc") {
		t.Fatal("a well-formed connect code was refused")
	}
}
