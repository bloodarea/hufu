// Package version provides the canonical product version and strict SemVer ordering.
// Follow AGENTS.md; database and launcher contract versions are not product versions.
package version

import (
	"errors"
	"regexp"
	"strings"
)

// Version is the only product version declaration, always bare SemVer.
const Version = "0.1.0"

// LauncherVersion is the independent Windows updater/launcher contract version.
const LauncherVersion = "1.0.0"

// CLI retains the existing v-prefixed CLI output contract.
func CLI() string { return "v" + Version }

// SemVer represents a validated Semantic Version 2.0.0 string.
type SemVer struct {
	Major, Minor, Patch string
	Prerelease          []string
	Build               []string
}

var pattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Parse accepts only bare, complete SemVer, with no spaces or v prefix.
func Parse(raw string) (SemVer, error) {
	m := pattern.FindStringSubmatch(raw)
	if m == nil {
		return SemVer{}, errors.New("invalid semantic version")
	}
	out := SemVer{Major: m[1], Minor: m[2], Patch: m[3]}
	if m[4] != "" {
		out.Prerelease = strings.Split(m[4], ".")
		for _, p := range out.Prerelease {
			if numeric(p) && len(p) > 1 && p[0] == '0' {
				return SemVer{}, errors.New("invalid numeric prerelease identifier")
			}
		}
	}
	if m[5] != "" {
		out.Build = strings.Split(m[5], ".")
	}
	return out, nil
}

// compareNumber uses validated decimal strings without integer overflow.
func compareNumber(a, b string) int {
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}

// Compare returns -1, 0, or 1 on SemVer precedence; invalid input is an error.
// Build metadata never affects precedence.
func Compare(a, b string) (int, error) {
	x, err := Parse(a)
	if err != nil {
		return 0, err
	}
	y, err := Parse(b)
	if err != nil {
		return 0, err
	}
	for _, pair := range [][2]string{{x.Major, y.Major}, {x.Minor, y.Minor}, {x.Patch, y.Patch}} {
		if n := compareNumber(pair[0], pair[1]); n != 0 {
			return n, nil
		}
	}
	if len(x.Prerelease) == 0 && len(y.Prerelease) != 0 {
		return 1, nil
	}
	if len(x.Prerelease) != 0 && len(y.Prerelease) == 0 {
		return -1, nil
	}
	for i := 0; i < len(x.Prerelease) && i < len(y.Prerelease); i++ {
		p, q := x.Prerelease[i], y.Prerelease[i]
		if p == q {
			continue
		}
		pn, qn := numeric(p), numeric(q)
		switch {
		case pn && qn:
			return compareNumber(p, q), nil
		case pn:
			return -1, nil
		case qn:
			return 1, nil
		default:
			return strings.Compare(p, q), nil
		}
	}
	if len(x.Prerelease) < len(y.Prerelease) {
		return -1, nil
	}
	if len(x.Prerelease) > len(y.Prerelease) {
		return 1, nil
	}
	return 0, nil
}

// Channel applies Hufu's release policy on top of valid SemVer.
// Unknown prerelease channels are not silently offered as installable builds.
func Channel(raw string) (string, error) {
	v, err := Parse(raw)
	if err != nil {
		return "", err
	}
	if len(v.Prerelease) == 0 {
		return "stable", nil
	}
	if len(v.Prerelease) == 2 && numeric(v.Prerelease[1]) && v.Prerelease[1] != "0" {
		switch v.Prerelease[0] {
		case "alpha", "beta", "rc":
			return v.Prerelease[0], nil
		}
	}
	return "", errors.New("unsupported Hufu release channel; expected alpha.N, beta.N or rc.N")
}
