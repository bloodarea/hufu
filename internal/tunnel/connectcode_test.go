// 注意事项：只用公开测试常量，不写入任何真实指纹或凭据。
package tunnel

import (
	"errors"
	"strings"
	"testing"
)

func testConnectPin() string { return "sha256:" + strings.Repeat("a1b2", 16) }

func TestEncodeParseConnectCodeRoundTrip(t *testing.T) {
	cases := []string{"127.0.0.1:7443", "192.168.1.10:19443", "hufu.example.test:443", "[::1]:9443", "[fe80::1]:8443"}
	for _, server := range cases {
		code, err := EncodeConnectCode(server, testConnectPin())
		if err != nil {
			t.Fatalf("encode %q: %v", server, err)
		}
		if !strings.HasPrefix(code, ConnectCodePrefix+"-") {
			t.Fatalf("code %q lacks envelope prefix", code)
		}
		parsed, err := ParseConnectCode(code)
		if err != nil {
			t.Fatalf("parse %q: %v", server, err)
		}
		want, _ := canonicalServer(server)
		if parsed.Server != want || parsed.Pin != testConnectPin() {
			t.Fatalf("round trip mismatch for %q", server)
		}
	}
}

func TestParseConnectCodeAcceptsTranscriptionVariants(t *testing.T) {
	code, err := EncodeConnectCode("192.168.1.10:19443", testConnectPin())
	if err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(code)
	if _, err = ParseConnectCode(lower); err != nil {
		t.Fatal("lowercase form must parse")
	}
	spaced := "  " + strings.ReplaceAll(code, "-", " ") + "\t"
	if _, err = ParseConnectCode(spaced); err != nil {
		t.Fatal("space-grouped form must parse")
	}
	aliased := strings.NewReplacer("0", "O", "1", "I").Replace(strings.ReplaceAll(code, ConnectCodePrefix, ""))
	parsed, err := ParseConnectCode(ConnectCodePrefix + aliased)
	if err != nil || parsed.Server != "192.168.1.10:19443" {
		t.Fatal("Crockford aliases O/I must decode to 0/1")
	}
}

func TestParseConnectCodeRejectsBadInput(t *testing.T) {
	good, err := EncodeConnectCode("127.0.0.1:7443", testConnectPin())
	if err != nil {
		t.Fatal(err)
	}
	body := strings.ReplaceAll(good, "-", "")
	// Flip one payload character as a stand-in for a mistyped transcription.
	mistyped := body[:5] + mutateAlphabet(body[5]) + body[6:]
	if _, err = ParseConnectCode(mistyped); !errors.Is(err, ErrConnectCodeChecksum) && !errors.Is(err, ErrInvalidConnectCode) {
		t.Fatalf("mistyped code accepted: %v", err)
	}
	for _, bad := range []string{"", "   ", "HU1", "HU1-", "XXXX-AAAA", good + "ZZ", body[:len(body)-3]} {
		if _, err = ParseConnectCode(bad); err == nil {
			t.Fatalf("invalid code %q accepted", bad)
		}
	}
}

func TestEncodeConnectCodeRejectsInvalidEndpointOrPin(t *testing.T) {
	if _, err := EncodeConnectCode("127.0.0.1", testConnectPin()); !errors.Is(err, ErrInvalidServer) {
		t.Fatal("endpoint without port must be rejected")
	}
	if _, err := EncodeConnectCode("127.0.0.1:7443", "sha256:abc"); !errors.Is(err, ErrInvalidPin) {
		t.Fatal("short pin must be rejected")
	}
	long := strings.Repeat("h", 254)
	if _, err := EncodeConnectCode(long+":7443", testConnectPin()); err == nil {
		t.Fatal("oversized hostname must be rejected")
	}
}

// mutateAlphabet returns a different character from the same alphabet.
func mutateAlphabet(char byte) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	i := strings.IndexByte(alphabet, char)
	return string(alphabet[(i+1)%len(alphabet)])
}
