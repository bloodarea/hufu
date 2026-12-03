#!/bin/sh
# Package the distributable Agent Skill as a versioned tar.gz plus a detached
# SHA-256 manifest and a deterministic file index.
#
# The version is read from agent-skill/SKILL.md front matter and must agree with
# cli-contract.tsv, so a package can never claim a version the contract does not.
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
version=$(awk '/^version: / { print $2; exit }' "$skill/SKILL.md")
case "$version" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) echo "package-agent-skill: SKILL.md has no valid 'version: vX.Y.Z' front matter" >&2; exit 1 ;;
esac
# The contract and the entrypoint must agree before anything is written.
contract_version=$(awk -F'|' '$1 == "version" { print $2; exit }' "$skill/cli-contract.tsv")
if [ -z "$contract_version" ]; then
    echo 'package-agent-skill: cli-contract.tsv has no version row' >&2
    exit 1
fi
if [ "$contract_version" != "$version" ]; then
    echo "package-agent-skill: SKILL.md version $version disagrees with cli-contract.tsv $contract_version" >&2
    exit 1
fi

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

# Deterministic archive: fixed mtime, ownership and mode so the digest depends
# only on content. Written through Python's tarfile so the result is identical
# on GNU tar, bsdtar and Windows builds instead of depending on tar extensions.
python - "$stage" "$prefix" <<'PYTHON'
import os
import sys
import tarfile

stage, prefix = sys.argv[1], sys.argv[2]
root = os.path.join(stage, prefix)
out = os.path.join(stage, prefix + ".tar.gz")
# gzip writes a timestamp header by default; pin it so the digest depends only
# on file content, not on when the archive was produced.
import gzip
raw = os.path.join(stage, prefix + ".tar")
with tarfile.open(raw, "w", format=tarfile.GNU_FORMAT) as archive:
    for directory, _dirs, files in os.walk(root):
        files.sort()
        for name in sorted(files):
            full = os.path.join(directory, name)
            arc = os.path.relpath(full, stage).replace(os.sep, "/")
            info = tarfile.TarInfo(arc)
            info.size = os.path.getsize(full)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with open(full, "rb") as data:
                archive.addfile(info, data)
with open(raw, "rb") as source, gzip.GzipFile(out, "wb", compresslevel=9, mtime=0) as sink:
    while True:
        chunk = source.read(1 << 16)
        if not chunk:
            break
        sink.write(chunk)
os.unlink(raw)
PYTHON

(
    cd "$stage"
    sha256sum "$archive" > "$archive.sha256"
    find "$prefix" -type f | sort > "$prefix.files.txt"
    printf 'version %s\n' "$version" > "$prefix.meta.txt"
    printf 'files %s\n' "$(wc -l < "$prefix.files.txt" | tr -d ' ')" >> "$prefix.meta.txt"
)

for file in "$archive" "$archive.sha256" "$prefix.files.txt" "$prefix.meta.txt"; do
    mv -f -- "$stage/$file" "$out/$file"
done

printf 'PACKAGE %s\n' "$out/$archive"
printf 'SHA256  %s\n' "$(cut -d' ' -f1 "$out/$archive.sha256")"
printf 'VERSION %s\n' "$version"
printf 'FILES   %s\n' "$(wc -l < "$out/$prefix.files.txt" | tr -d ' ')"
printf 'MANIFEST %s\n' "$out/$archive.sha256"
