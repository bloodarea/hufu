#!/bin/sh
# prune-e2e-evidence.sh keeps the evidence tree from growing without bound.
#
# Every E2E run writes a complete evidence directory (screenshots, a copy of the
# deployment database, npm cache logs). That is deliberate — a failing run must
# be diagnosable — but nothing ever removed the old ones, so the tree reached
# dozens of runs and tens of megabytes while the documents referenced only a
# handful.
#
# Retention rule: keep the newest run per suite plus any run a tracked document
# explicitly cites. Everything else is deleted. Runs are never deleted while the
# document that cites them still exists, because a dangling evidence path in an
# acceptance record is worse than a slightly larger directory.
#
# Usage: sh scripts/prune-e2e-evidence.sh [--dry-run]
set -eu
LC_ALL=C
export LC_ALL

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$script_dir/.." && pwd)
dry_run=0
case "${1:-}" in
    "") ;;
    --dry-run) dry_run=1 ;;
    *) printf '%s\n' 'usage: prune-e2e-evidence.sh [--dry-run]' >&2; exit 2 ;;
esac

internal=$root/docs/internal
[ -d "$internal" ] || { printf '%s\n' 'no docs/internal directory; nothing to prune'; exit 0; }

suites="desktop-loop-e2e e2e-all m3-04-e2e windows-desktop-loop"
# Keep the working list outside the repository: a stray file here would look
# like a tracked artefact.
cited=$(mktemp)
trap 'rm -f "$cited"' EXIT HUP INT TERM

# Collect every run directory a document mentions. The path is matched as text
# so a cited run is protected even if the document links it relatively.
for doc in "$internal"/*.md "$root"/docs/*.md; do
    [ -f "$doc" ] || continue
    # -h suppresses the per-file prefix grep adds for multiple files; without it
    # every cited path would carry "document:path" and never match a directory.
    grep -ho 'docs/internal/[A-Za-z0-9_-]*/run-[0-9TZ:-]*' "$doc" 2>/dev/null >> "$cited" || true
done
sort -u "$cited" -o "$cited"

removed=0
kept=0
for suite in $suites; do
    dir=$internal/$suite
    [ -d "$dir" ] || continue
    newest=$(ls -1d "$dir"/run-* 2>/dev/null | sort | tail -1)
    for run in $(ls -1d "$dir"/run-* 2>/dev/null | sort); do
        # Build the citation key from the suite name and the run directory
        # rather than by stripping $root: MSYS reports the repository root as
        # /f/... while `ls` returns F:\..., so a prefix strip never matches. The
        # key must equal the literal path a document cites.
        rel="docs/internal/$suite/$(basename "$run")"
        keep=0
        [ "$run" = "$newest" ] && keep=1
        grep -qxF "$rel" "$cited" && keep=1
        if [ "$keep" = 1 ]; then
            kept=$((kept + 1))
            continue
        fi
        if [ "$dry_run" = 1 ]; then
            printf 'would remove %s\n' "$rel"
        else
            rm -rf -- "$run"
            printf 'removed %s\n' "$rel"
        fi
        removed=$((removed + 1))
    done
done

if [ "$dry_run" = 1 ]; then
    printf '%s\n' "dry run: $removed run director(ies) would be removed, $kept kept"
else
    printf '%s\n' "pruned $removed run director(ies); $kept kept (newest per suite + every cited run)"
fi
