#!/bin/sh
# Official release builds only the loose directory format.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
if [ "$#" -gt 2 ]; then
    printf '%s\n' 'usage: build.sh [windows|linux|darwin] [amd64|arm64]' >&2
    exit 2
fi
os=${1:-$(go env GOHOSTOS)}
arch=${2:-$(go env GOHOSTARCH)}
if command -v python3 >/dev/null 2>&1; then py=python3; else py=python; fi
exec "$py" scripts/build_loose.py "$os" "$arch"
