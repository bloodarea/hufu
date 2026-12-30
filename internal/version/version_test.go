// Tests for Hufu's canonical versions and SemVer precedence.
// Follow AGENTS.md; reject malformed product versions rather than guessing.
package version

import "testing"

func TestParse(t *testing.T) {
	for _, s := range []string{"0.1.0", "1.2.3-alpha.1+sha.a1b2c3", "1.0.0+001", "1.0.0-alpha01", "99999999999999999999.0.0"} {
		if _, err := Parse(s); err != nil {
			t.Errorf("Parse(%q): %v", s, err)
		}
	}
	for _, s := range []string{"v1.2.3", " 1.2.3", "1.2.3\n", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3-", "1.2.3+", "1.2.3-alpha.01", "1.2.3-alpha..1", "1.2.3-foo_", "1.2.3+foo..bar", "1.2.3-beta.1+"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("accepted invalid version %q", s)
		}
	}
}
func TestCompare(t *testing.T) {
	ordered := []string{"0.9.9", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta.1", "1.0.0-rc.1", "1.0.0", "1.9.0", "1.10.0", "99999999999999999999.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			got, err := Compare(a, b)
			if err != nil || got != want {
				t.Errorf("Compare(%q,%q)=(%d,%v), want %d", a, b, got, err, want)
			}
		}
	}
	if got, err := Compare("1.0.0+build.001", "1.0.0+build.2"); err != nil || got != 0 {
		t.Fatalf("metadata: %d %v", got, err)
	}
	if _, err := Compare("1.0", "1.0.0"); err == nil {
		t.Fatal("invalid version compared")
	}
}
func TestChannel(t *testing.T) {
	for v, want := range map[string]string{"0.1.0": "stable", "0.2.0-alpha.1": "alpha", "0.2.0-beta.1": "beta", "0.2.0-rc.1+sha.x": "rc"} {
		got, err := Channel(v)
		if err != nil || got != want {
			t.Errorf("Channel(%q)=(%q,%v)", v, got, err)
		}
	}
	for _, s := range []string{"1.0.0-custom.1", "1.0.0-alpha", "1.0.0-alpha.0", "1.0.0-alpha.2.extra"} {
		if _, err := Channel(s); err == nil {
			t.Errorf("accepted unsupported channel: %s", s)
		}
	}
	if CLI() != "v"+Version {
		t.Fatal("CLI contract mismatch")
	}
}
