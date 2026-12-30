// cli_discover.go finds an installed hufu executable without asking the operator.
//
// Discovery order is deliberate: an explicit operator choice wins (handled by
// resolveCLI), then the binary shipped beside the desktop build, then well-known
// install directories, and only then PATH. Well-known directories come before
// PATH because a hufu in a known install location is the intended one, whereas a
// hufu on PATH could be a development build or an unrelated lookalike.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// discoverCLI returns the first executable that passes validateCLIPath, plus the
// list of locations it examined so a failure can be explained rather than
// guessed at.
// cliPathEnv lets a deployment pin the CLI without a per-machine UI choice, which
// is what makes a packaged install reproducible across many hosts.
const cliPathEnv = "HUFU_CLI_PATH"

func discoverCLI() (path string, examined []string) {
	// An environment override is checked first: an operator who set it means it,
	// and silently preferring a sibling binary would hide a misconfigured deploy.
	if raw := strings.TrimSpace(os.Getenv(cliPathEnv)); raw != "" {
		examined = append(examined, cliPathEnv+"="+raw)
		// A relative override would resolve against whatever working directory the
		// desktop happened to start in, so a deployment pin must be absolute to be
		// reproducible across launches.
		if !filepath.IsAbs(raw) {
			return "", append(examined, cliPathEnv+":<not absolute>")
		}
		if err := validateCLIPath(raw); err == nil {
			return raw, examined
		}
		// A set-but-invalid override is reported, not skipped: the operator asked
		// for this path, so falling back quietly would look like it worked.
		return "", append(examined, cliPathEnv+":<invalid>")
	}
	examined = append(examined, candidateLocations()...)
	for _, candidate := range examined {
		if err := validateCLIPath(candidate); err == nil {
			return candidate, examined
		}
	}
	// PATH is last: it is the widest net and the most likely to hold something
	// unintended, so a known location always wins.
	if found, err := exec.LookPath(candidateCLIName()); err == nil && validateCLIPath(found) == nil {
		examined = append(examined, "PATH:"+found)
		return found, examined
	}
	examined = append(examined, "PATH:<not found>")
	return "", examined
}

// candidateLocations lists plausible install paths for this platform. Only paths
// derived from the environment are used; nothing is hard-coded to a machine.
func candidateLocations() []string {
	name := candidateCLIName()
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
	}
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		// A per-user install lives under LOCALAPPDATA; a machine-wide one under
		// ProgramFiles. Both are conventional for Go/Wails distributions.
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			candidates = append(candidates,
				filepath.Join(local, "Programs", "hufu", name),
				filepath.Join(local, "hufu", name),
			)
		}
		if programFiles := os.Getenv("ProgramFiles"); programFiles != "" {
			candidates = append(candidates, filepath.Join(programFiles, "hufu", name))
		}
		if programFilesX86 := os.Getenv("ProgramFiles(x86)"); programFilesX86 != "" {
			candidates = append(candidates, filepath.Join(programFilesX86, "hufu", name))
		}
	case "darwin":
		if home != "" {
			candidates = append(candidates, filepath.Join(home, ".local", "bin", name))
		}
		candidates = append(candidates, filepath.Join("/usr/local/bin", name), filepath.Join("/opt/homebrew/bin", name))
	default:
		if home != "" {
			candidates = append(candidates,
				filepath.Join(home, ".local", "bin", name),
				filepath.Join(home, "bin", name),
			)
		}
		candidates = append(candidates, filepath.Join("/usr/local/bin", name), filepath.Join("/usr/bin", name))
	}
	// Deduplicate so the examined list is honest about how many places were tried.
	seen := make(map[string]bool, len(candidates))
	out := candidates[:0]
	for _, c := range candidates {
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// describeDiscovery renders the search for an operator who needs to know why no
// CLI was found, without leaking absolute paths into a screenshot-sized message.
func describeDiscovery(examined []string) string {
	if len(examined) == 0 {
		return "未搜索任何位置"
	}
	names := make([]string, 0, len(examined))
	for _, path := range examined {
		base := filepath.Base(path)
		if base == candidateCLIName() {
			base = filepath.Base(filepath.Dir(path)) + string(filepath.Separator) + base
		}
		names = append(names, base)
	}
	if len(names) > 6 {
		names = append(names[:6], "…")
	}
	return strings.Join(names, "、")
}
