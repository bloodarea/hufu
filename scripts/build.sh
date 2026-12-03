#!/bin/sh
# Build the CLI and headless server with pure Go. Windows amd64 also builds WebView2.
# Usage: sh scripts/build.sh [windows|linux|darwin] [amd64|arm64]
# With no arguments, build for the Go toolchain's host OS and architecture.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if [ "$#" -gt 2 ]; then
    printf '%s\n' 'usage: build.sh [windows|linux|darwin] [amd64|arm64]' >&2
    exit 2
fi
os=${1:-$(go env GOHOSTOS)}
arch=${2:-$(go env GOHOSTARCH)}
case "$os/$arch" in
    windows/amd64|windows/arm64|linux/amd64|linux/arm64|darwin/amd64|darwin/arm64) ;;
    *) printf 'unsupported build target: %s/%s\n' "$os" "$arch" >&2; exit 2 ;;
esac

ext=
if [ "$os" = windows ]; then ext=.exe; fi
out="$root/bin/$os-$arch"
mkdir -p "$root/bin"
stage=$(mktemp -d "$root/bin/.build.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

# tags: nogui drops the native WebView2 host, and non-Windows builds also need
# purego because the desktop CLI wiring still imports the Wails module, whose
# build guard rejects CGO_ENABLED=0 on linux/darwin without that tag. Both are
# build-time only; neither changes what the binaries do.
tags=nogui
if [ "$os" != windows ]; then tags=nogui,purego; fi

printf 'Building hufu and hufud for %s/%s\n' "$os" "$arch"
CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -buildvcs=false -tags "$tags" -trimpath -ldflags '-s -w' -o "$stage/hufud$ext" ./cmd/hufud
CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -buildvcs=false -trimpath -ldflags '-s -w' -o "$stage/hufu$ext" ./cmd/hufu
if [ "$os/$arch" = windows/amd64 ]; then
    printf '%s\n' 'Building hufud-desktop for WebView2'
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -buildvcs=false -trimpath -ldflags '-s -w' -o "$stage/hufud-desktop$ext" ./cmd/hufud
fi

mkdir -p "$out"
for binary in "$stage"/*; do
    mv -f -- "$binary" "$out/"
done
printf 'Binaries are in %s\n' "$out"
