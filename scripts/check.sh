#!/bin/sh
# Hufu red-line gate. Follow AGENTS.md; keep fixtures isolated under testdata.
# Usage: sh scripts/check.sh [all|proxy|logs|docs|headers|quality] [repository-root]
set -u

script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd) || exit 2
if [ "$#" -gt 2 ]; then
    printf '%s\n' 'usage: check.sh [all|proxy|logs|docs|headers|quality] [repository-root]' >&2
    exit 2
fi
mode=${1:-all}
root=${2:-$script_dir/..}
if ! command -v go >/dev/null 2>&1; then
    printf '%s\n' 'ERROR guard: Go toolchain is required (standard library only)' >&2
    exit 2
fi
exec go run "$script_dir/guard/main.go" "$mode" "$root"
