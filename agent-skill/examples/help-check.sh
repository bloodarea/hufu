#!/bin/sh
# Standalone syntax-only proof. Read only this copied package and a CLI binary.
# --help replaces any child separator/argv: no trust/bind/exec is performed.
set -eu
[ "$#" -eq 1 ] || { echo 'usage: help-check.sh /absolute/path/to/hufu' >&2; exit 2; }
bin=$1
package=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=$(awk '/^version: / { print $2; exit }' "$package/SKILL.md")
actual=$("$bin" --version | tr -d '\r')
[ "$version" = "$actual" ] || { echo "version mismatch: $version != $actual" >&2; exit 1; }
# Explicitly fake, help-only placeholders; never reuse as operational trust.
client='standalone-client-dir'
tunnel='example.invalid:7443'
pin='sha256:0000000000000000000000000000000000000000000000000000000000000000'
cache='standalone-npm-cache'
count=0
while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    saved_ifs=$IFS
    IFS='|'
    set -f
    # Intentional delimiter splitting of package data, never eval or a shell.
    set -- $line
    IFS=$saved_ifs
    label=$1
    shift
    remaining=$#
    while [ "$remaining" -gt 0 ]; do
        token=$1
        shift
        case "$token" in
            CLIENT_DIR) token=$client;;
            TUNNEL) token=$tunnel;;
            TUNNEL_PIN) token=$pin;;
            NPM_CACHE) token=$cache;;
            ACCESS_CODE) token=HU1-HELP-ONLY;;
            NEW_OUTPUT) token=help-only-new-output;;
        esac
        set -- "$@" "$token"
        remaining=$((remaining - 1))
    done
    printf 'ASSEMBLED %s:' "$label"
    printf ' <%s>' "$bin" "$@"
    printf '\n'
    # Keep only Hufu argv; --help must be before the child separator and after
    # flag values, because Cobra command discovery does not parse root help first.
    remaining=$#
    while [ "$remaining" -gt 0 ]; do
        token=$1
        shift
        remaining=$((remaining - 1))
        if [ "$token" = -- ]; then
            while [ "$remaining" -gt 0 ]; do
                shift
                remaining=$((remaining - 1))
            done
            break
        fi
        set -- "$@" "$token"
    done
    if ! help=$("$bin" "$@" --help); then
        echo "FAIL command help: $label" >&2
        exit 1
    fi
    help=$(printf '%s\n' "$help" | tr -d '\r')
    case "$label" in
        'exec '*) expected='  hufu exec ';;
        *) expected="  hufu $label ";;
    esac
    printf '%s\n' "$help" | awk -v expected="$expected" '
      index($0, expected)==1 { found=1 }
      END { exit !found }
    ' || { echo "FAIL help target: $label" >&2; exit 1; }
    printf 'PASS help syntax: %s\n' "$label"
    count=$((count + 1))
done < "$package/examples/commands.tsv"
printf 'PASS standalone templates: %s; version=%s; no repository lookup, network, enrollment, or trust mutation\n' "$count" "$actual"
