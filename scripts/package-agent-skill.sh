#!/bin/sh
# Package the distributable Agent Skill as a versioned tar.gz plus a detached
# SHA-256 manifest and a deterministic file index.
#
# The canonical product version must match both Skill and CLI contract.
# Section files are listed from a fixed manifest; any file that would be shipped
# but is not listed is reported rather than silently included or silently lost.
#
# Usage: sh scripts/package-agent-skill.sh [output-dir]
# Default output: $root/bin/agent-skill (git-ignored). Never the repository root.
set -eu
LC_ALL=C
export LC_ALL

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$script_dir/.." && pwd)
# HUFU_SKILL_DIR is honoured so the packager can be exercised against a copy
# without touching the tree being shipped.
skill=${HUFU_SKILL_DIR:-$root/agent-skill}
out=${1:-$root/bin/agent-skill}

[ -f "$skill/SKILL.md" ] || { echo "package-agent-skill: missing $skill/SKILL.md" >&2; exit 1; }
version=$(python "$script_dir/product_version.py" "$skill")

# Everything that constitutes the package. Tests and archived drafts stay in the
# source tree: they are maintainer material, not consumer instructions.
manifest=${HUFU_SKILL_MANIFEST:-$root/scripts/agent-skill-manifest.txt}
[ -f "$manifest" ] || { echo "package-agent-skill: missing $manifest" >&2; exit 1; }

prefix="hufu-agent-skill-$version"
archive=$prefix.tar.gz
mkdir -p "$out"
stage=$(mktemp -d "$out/.package.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$stage/$prefix"

missing=0
while IFS= read -r name; do
    [ -n "$name" ] || continue
    case "$name" in \#*) continue ;; esac
    if [ ! -f "$skill/$name" ]; then
        echo "package-agent-skill: manifest lists a missing file: $name" >&2
        missing=$((missing + 1))
        continue
    fi
    mkdir -p "$stage/$prefix/$(dirname -- "$name")"
    cp -- "$skill/$name" "$stage/$prefix/$name"
    chmod 0644 "$stage/$prefix/$name"
done < "$manifest"
[ "$missing" -eq 0 ] || { echo "package-agent-skill: $missing manifest entries missing" >&2; exit 1; }

# Files present in the package directory but absent from the manifest are a
# maintenance error: either the manifest or the tree is stale, and shipping an
# unlisted file would make the package contents unpredictable.
unlisted=0
# Maintainer-only material is excluded here: archived drafts, the acceptance
# harness, and the raw evidence logs (whose summary is verification.md).
(cd "$skill" && find . -type f \
    ! -path './olds/*' ! -path './tests/*' ! -name '*.log' \
    | sed 's|^\./||' | sort) > "$stage/present.txt"
sort "$manifest" | grep -v '^#' | sed '/^$/d' > "$stage/listed.txt"
while IFS= read -r name; do
    grep -Fxq -- "$name" "$stage/listed.txt" || { echo "package-agent-skill: unlisted file in agent-skill/: $name" >&2; unlisted=$((unlisted + 1)); }
done < "$stage/present.txt"
[ "$unlisted" -eq 0 ] || { echo "package-agent-skill: $unlisted unlisted files" >&2; exit 1; }

# Use the same deterministic archive writer as release.py.
python - "$stage" "$prefix" "$manifest" "$script_dir" <<'PYTHON'
from pathlib import Path
import sys
stage,prefix,manifest,script_dir=sys.argv[1:]
sys.path.insert(0,script_dir)
from release import SKILL_FILES,write_tar
stage=Path(stage)
names=[line for line in Path(manifest).read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
if tuple(names)!=SKILL_FILES:
    raise ValueError("Skill manifest and release file list disagree")
write_tar(stage/(prefix+".tar.gz"),prefix,[(name,stage/prefix/name,0o644) for name in names])
PYTHON

(
    cd "$stage"
    sha256sum "$archive" > "$archive.sha256"
    find "$prefix" -type f | sort > "$prefix.files.txt"
    printf 'version %s\n' "$version" > "$prefix.meta.txt"
    printf 'files %s\n' "$(wc -l < "$prefix.files.txt" | tr -d ' ')" >> "$prefix.meta.txt"
)

python - "$stage" "$out" "$prefix" "$script_dir" <<'PYTHON'
from pathlib import Path
import sys
stage,out,prefix,script_dir=sys.argv[1:]
sys.path.insert(0,script_dir)
from release import publish_immutable
for suffix in (".tar.gz",".tar.gz.sha256",".files.txt",".meta.txt"):
    name=prefix+suffix
    publish_immutable(Path(stage)/name,Path(out)/name)
PYTHON

printf 'PACKAGE %s\n' "$out/$archive"
printf 'SHA256  %s\n' "$(cut -d' ' -f1 "$out/$archive.sha256")"
printf 'VERSION %s\n' "$version"
printf 'FILES   %s\n' "$(wc -l < "$out/$prefix.files.txt" | tr -d ' ')"
printf 'MANIFEST %s\n' "$out/$archive.sha256"
