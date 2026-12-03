#!/bin/sh
# build.sh produces the distributable binaries under bin/.
#
# Every earlier verification run compiled into a temporary directory that was
# deleted afterwards, so there was nothing a user could actually run. This
# script is the single supported way to produce artefacts, and it writes only
# inside bin/ (which is git-ignored) so build output never pollutes the tree.
#
# Usage: sh scripts/build.sh [windows|linux|darwin] [arch]
# Default target is the host platform.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

OS=${1:-}
ARCH=${2:-}
if [ -z "$OS" ]; then
	case "$(uname -s)" in
		MINGW* | MSYS* | CYGWIN*) OS=windows ;;
		Darwin) OS=darwin ;;
		*) OS=linux ;;
	esac
fi
if [ -z "$ARCH" ]; then
	case "$(uname -m)" in
		aarch64 | arm64) ARCH=arm64 ;;
		*) ARCH=amd64 ;;
	esac
fi

EXT=""
[ "$OS" = "windows" ] && EXT=".exe"

OUT="$ROOT/bin/$OS-$ARCH"
mkdir -p "$OUT"

VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo v0.1.0)
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
# The service has no injectable version symbol, so stamp only the CLI.
CLI_LDFLAGS="-s -w -X main.version=$VERSION"
SVC_LDFLAGS="-s -w"

say() { printf '%s\n' "$*"; }

say "building hufu $VERSION ($COMMIT) for $OS/$ARCH -> bin/$OS-$ARCH"

# The headless service is pure Go, so it builds anywhere with CGO disabled.
say "  hufud$EXT           (headless Web console)"
CGO_ENABLED=0 GOOS=$OS GOARCH=$ARCH go build -tags nogui -trimpath -ldflags "$SVC_LDFLAGS" -o "$OUT/hufud$EXT" ./cmd/hufud

say "  hufu$EXT            (cross-platform CLI)"
CGO_ENABLED=0 GOOS=$OS GOARCH=$ARCH go build -trimpath -ldflags "$CLI_LDFLAGS" -o "$OUT/hufu$EXT" ./cmd/hufu

# The desktop shell needs Wails + WebView2, which only exist on Windows/amd64.
if [ "$OS" = "windows" ] && [ "$ARCH" = "amd64" ]; then
	say "  hufud-desktop$EXT   (Windows desktop console, Wails v3 + WebView2)"
	GOOS=$OS GOARCH=$ARCH go build -trimpath -ldflags "$SVC_LDFLAGS" -o "$OUT/hufud-desktop$EXT" ./cmd/hufud
else
	say "  hufud-desktop       SKIPPED (Wails/WebView2 is Windows amd64 only)"
fi

say ""
say "artefacts in bin/$OS-$ARCH:"
for f in "$OUT"/*"$EXT"; do
	[ -f "$f" ] || continue
	size=$(wc -c <"$f" | tr -d ' ')
	sha=$(sha256sum "$f" | cut -d' ' -f1)
	printf '  %-22s %10s bytes  sha256=%s\n' "$(basename "$f")" "$size" "${sha%"${sha#????????????????}"}…"
done

say ""
say "desktop: launch bin/$OS-$ARCH/hufud-desktop$EXT — a fresh data directory provisions its own administrator."
say "web:     launch hufud serve --web, then run 'hufud admin init' to create the administrator."
say "next steps are in docs/build-and-run.md."
