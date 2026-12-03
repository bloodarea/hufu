#!/usr/bin/env python3
"""Cross-build Hufu and package every release artefact with standard-library tools.

The script owns the whole release: it builds the requested platforms through
scripts/build.sh, packages each target with an adjacent .sha256, and folds the
reviewed Agent Skill into a separate archive. It never tags, pushes, or publishes
anything; a release is only the files it writes into the output directory.

Every archive is reproducible: fixed mtimes, ownership and modes mean the same
sources produce the same digest.
"""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
TARGETS = tuple(f"{os_name}-{arch}" for os_name in ("windows", "linux", "darwin") for arch in ("amd64", "arm64"))
# Targets that additionally produce the native desktop shell.
DESKTOP_TARGETS = ("windows-amd64",)

SKILL_FILES = (
    "README.md", "SKILL.md", "cli-contract.tsv", "commands.md", "json-output.md", "safety.md",
    "examples/commands.tsv", "examples/help-check.sh", "examples/workflow.md",
    "evidence/verification.md",
)


def release_version():
    skill = (ROOT / "agent-skill/SKILL.md").read_text(encoding="utf-8")
    match = re.search(r"^version: (v\d+\.\d+\.\d+)$", skill, re.MULTILINE)
    if not match:
        raise ValueError("Agent Skill has no valid release version")
    version = match[1]
    contract = (ROOT / "agent-skill/cli-contract.tsv").read_text(encoding="utf-8")
    cli = (ROOT / "cmd/hufu/main.go").read_text(encoding="utf-8")
    if f"version|{version}" not in contract.splitlines() or not re.search(
        rf'^var version = "{re.escape(version)}"$', cli, re.MULTILINE
    ):
        raise ValueError("Agent Skill, contract and CLI release versions differ")
    return version


def release_entries(target):
    if target == "agent-skill":
        return [(name, ROOT / "agent-skill" / name, 0o644) for name in SKILL_FILES]
    ext = ".exe" if target.startswith("windows-") else ""
    names = [f"hufu{ext}", f"hufud{ext}"]
    # The native desktop shell is WebView2-backed and exists only for Windows
    # amd64; every other platform ships the headless server and runs it with
    # serve --web. build.sh applies the same rule, so the two cannot disagree.
    if target in DESKTOP_TARGETS:
        names.append("hufud-desktop.exe")
    entries = [(name, ROOT / "bin" / target / name, 0o755) for name in names]
    entries.append(("README.md", ROOT / "deploy/INSTALL.md", 0o644))
    # The reviewed Agent Skill travels with every binary release so an operator
    # never has to guess which skill revision matches these executables.
    for name, source, _mode in release_entries("agent-skill"):
        entries.append((f"agent-skill/{name}", source, 0o644))
    return entries


def write_zip(path, prefix, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, source, mode in entries:
            info = zipfile.ZipInfo(f"{prefix}/{name}")
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with source.open("rb") as data, archive.open(info, "w") as item:
                shutil.copyfileobj(data, item)


def write_tar(path, prefix, entries):
    with path.open("wb") as stream, gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            for name, source, mode in entries:
                info = tarfile.TarInfo(f"{prefix}/{name}")
                info.mode = mode
                info.size = source.stat().st_size
                with source.open("rb") as data:
                    archive.addfile(info, data)


def build(target, root):
    """Build one target through the single supported build entry point."""
    os_name, arch = target.split("-")
    # build.sh writes to bin/<target>/ and refuses unsupported combinations.
    subprocess.run(
        ["sh", str(root / "scripts" / "build.sh"), os_name, arch],
        check=True,
        cwd=root,
    )


def packaged_skill_archive(out, version):
    """Write the Agent Skill archive and its digest, returning both paths."""
    entries = release_entries("agent-skill")
    for _, source, _ in entries:
        if source.is_symlink() or not source.is_file() or not source.stat().st_size:
            raise ValueError(f"missing, empty or non-regular skill input: {source}")
    prefix = f"hufu-agent-skill-{version}"
    filename = prefix + ".tar.gz"
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temporary:
        stage = Path(temporary)
        archive = stage / filename
        write_tar(archive, prefix, entries)
        digest = hashlib.file_digest(archive.open("rb"), "sha256").hexdigest()
        (stage / f"{filename}.sha256").write_text(
            f"{digest}  {filename}\n", encoding="ascii", newline="\n"
        )
        destination = out / filename
        os.replace(archive, destination)
        os.replace(stage / f"{filename}.sha256", out / f"{filename}.sha256")
    return destination


def package(target, out):
    prefix = f"hufu-{release_version()}-{target}"
    entries = release_entries(target)
    for _, source, _ in entries:
        if source.is_symlink() or not source.is_file() or not source.stat().st_size:
            raise ValueError(f"missing, empty or non-regular release input: {source}")
    use_zip = target.startswith("windows-") or target == "agent-skill"
    filename = prefix + (".zip" if use_zip else ".tar.gz")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temporary:
        stage = Path(temporary)
        archive = stage / filename
        write_archive = write_zip if use_zip else write_tar
        write_archive(archive, prefix, entries)
        manifest = stage / f"{filename}.sha256"
        with archive.open("rb") as data:
            digest = hashlib.file_digest(data, "sha256").hexdigest()
        manifest.write_text(f"{digest}  {filename}\n", encoding="ascii", newline="\n")
        destination = out / filename
        os.replace(archive, destination)
        os.replace(manifest, out / manifest.name)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "targets",
        nargs="*",
        choices=(*TARGETS, "agent-skill"),
        metavar="{windows,linux,darwin}-{amd64,arm64}|agent-skill",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--all", action="store_true", help="build and package every target")
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="package what is already in bin/ instead of building it",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="print the plan and write nothing"
    )
    args = parser.parse_args()

    out = args.output.resolve()
    targets = list(TARGETS) if args.all else list(args.targets)
    if not targets:
        parser.error("name at least one target, or pass --all")
    if "agent-skill" in targets and len(targets) > 1:
        pass  # allowed: the skill is packaged alongside, not instead of, binaries

    version = release_version()
    plan = [(target, args.no_build or target == "agent-skill") for target in targets]
    if args.dry_run:
        print(f"release {version} into {out}")
        for target, skip_build in plan:
            ext = ".zip" if target.startswith("windows-") or target == "agent-skill" else ".tar.gz"
            print(f"  {'package' if skip_build else 'build+package'} {target} -> {target}{ext}")
            if target in DESKTOP_TARGETS:
                print(f"    desktop shell: hufud-desktop.exe included")
            elif target != "agent-skill":
                print(f"    desktop shell: skipped (windows-amd64 only)")
        print("nothing written (dry run)")
        return

    failures = []
    for target, skip_build in plan:
        try:
            if target == "agent-skill":
                print(packaged_skill_archive(out, version))
                continue
            if not skip_build:
                build(target, ROOT)
            print(package(target, out))
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            failures.append((target, error))
            print(f"release: {target}: {error}", file=sys.stderr)
    if failures:
        print(
            f"release: {len(failures)} of {len(plan)} targets failed",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
