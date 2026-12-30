#!/bin/sh
# Verify the distributable declaration against every real CLI help node.
# No network, enrollment, credential request, or trust mutation is performed.
set -eu
LC_ALL=C
export LC_ALL
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
skill_dir=${HUFU_SKILL_DIR:-"$repo_dir/agent-skill"}
mode=${1:-check}
case "$mode" in check|--print-surface) ;; *) echo 'usage: verify-agent-skill.sh [check|--print-surface]' >&2; exit 2;; esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
if [ -n "${HUFU_BIN:-}" ]; then
    bin=$HUFU_BIN
else
    bin=$work/hufu.exe
    (cd "$repo_dir" && go build -o "$bin" ./cmd/hufu)
fi
# Help defaults can otherwise depend on the invoking user's environment.
unset HUFU_SERVER HUFU_PROVIDER HUFU_NPM_SCOPE HUFU_GIT_UPSTREAM
surface=$work/actual.tsv
: > "$surface"
version=$("$bin" --version | tr -d '\r')
printf 'version|%s\n' "$version" >> "$surface"
printf 'root\n' > "$work/queue"
visited=0
while [ -s "$work/queue" ]; do
    IFS= read -r path < "$work/queue"
    awk 'NR > 1' "$work/queue" > "$work/next"
    mv "$work/next" "$work/queue"
    # Paths only come from command names printed by the CLI; reject shell words.
    case "$path" in *[!a-z0-9\ -]*) echo "invalid command path: $path" >&2; exit 1;; esac
    if [ "$path" = root ]; then
        "$bin" --help > "$work/help"
    else
        set -f
        # Intentional word splitting for a CLI-provided command path, never eval.
        # shellcheck disable=SC2086
        set -- $path
        "$bin" "$@" --help > "$work/help"
        set +f
    fi
    tr -d '\r' < "$work/help" > "$work/clean-help"
    awk -v path="$path" '
      /^Usage:$/ { usage=1; section=""; next }
      usage && /^  hufu/ { sub(/^  /, ""); print "usage|" path "|" $0; usage=0; next }
      /^Available Commands:$/ { section="commands"; next }
      /^Flags:$/ { section="local"; next }
      /^Global Flags:$/ { section="global"; next }
      /^[^ ]/ { section="" }
      section=="commands" && /^  [a-z]/ { print "command|" path "|" $1 }
      (section=="local" || section=="global") && /--[a-z]/ {
        line=$0; sub(/^ +/, "", line); split(line, cols, /  +/)
        gsub(/,/, "", cols[1]); count=split(cols[1], words, / +/)
        name=""; short="-"; type="bool"
        for (i=1;i<=count;i++) {
          if (words[i] ~ /^--/) { name=words[i]; if (i<count) type=words[i+1] }
          else if (words[i] ~ /^-[a-z]$/) short=words[i]
        }
        if (name!="") print "flag|" path "|" section "|" name "|" type "|" short
      }
    ' "$work/clean-help" >> "$surface"
    awk -v path="$path" '
      /^Available Commands:$/ { found=1; next }
      found && /^[^ ]/ { found=0 }
      found && /^  [a-z]/ { if(path=="root") print $1; else print path " " $1 }
    ' "$work/clean-help" >> "$work/queue"
    visited=$((visited + 1))
done
sort "$surface" > "$work/actual-sorted.tsv"
if [ "$mode" = --print-surface ]; then
    cat "$work/actual-sorted.tsv"
    exit 0
fi
[ -f "$skill_dir/cli-contract.tsv" ] || { echo 'missing cli-contract.tsv' >&2; exit 1; }
sort "$skill_dir/cli-contract.tsv" > "$work/expected-sorted.tsv"
if ! diff -u "$work/expected-sorted.tsv" "$work/actual-sorted.tsv"; then
    echo 'FAIL: documented CLI surface differs from actual help/version' >&2
    exit 1
fi
skill_version=$(awk '/^version: / { print $2; exit }' "$skill_dir/SKILL.md")
if [ "$skill_version" != "$version" ]; then
    printf 'FAIL: SKILL.md version=%s CLI version=%s\n' "$skill_version" "$version" >&2
    exit 1
fi
printf 'PASS version: %s (SKILL.md = CLI)\n' "$version"
printf 'PASS root commands: '
awk -F '|' '$1=="command" && $2=="root" { printf "%s%s", sep, $3; sep=" / " } END { print "" }' "$surface"
printf 'PASS root persistent flags: '
# Root help/version are Cobra local utility flags, not persistent configuration.
awk -F '|' '$1=="flag" && $2=="root" && $4!="--help" && $4!="--version" { printf "%s%s", sep, $4; sep=" / " } END { print "" }' "$surface"
printf 'PASS help nodes: %s (root + all descendants); commands/usage/local+inherited flags/types/aliases diff: zero\n' "$visited"
