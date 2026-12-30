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
import json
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

from product_version import channel, data_version, launcher_version, product_version
from build_loose import managed_replace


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
    return product_version()


def editions(target):
    os_name, arch = target.split("-")
    rows = [(f"{os_name}-web-{arch}", "web")]
    if target in DESKTOP_TARGETS:
        rows.append((f"{os_name}-desktop-{arch}", "windows"))
    return rows


def release_entries(target, package_root=None, folder=None):
    if target == "agent-skill":
        return [(name, ROOT / "agent-skill" / name, 0o644) for name in SKILL_FILES]
    os_name, edition, arch = target.split("-")
    ext = ".exe" if os_name == "windows" else ""
    base = package_root / folder
    meta = json.loads((base / "distribution.json").read_text(encoding="utf-8"))
    if any(meta.get(k)!=v for k,v in {"format":"loose","platform":os_name,"architecture":arch,"edition":folder}.items()):
        raise ValueError(f"not the requested loose distribution: {base}")
    server = "hufud-desktop.exe" if edition == "desktop" else f"hufud{ext}"
    forbidden = "hufud.exe" if edition == "desktop" else "hufud-desktop.exe"
    if (base / forbidden).exists():
        raise ValueError(f"mixed server editions: {base}")
    entries = [(server, base / server, 0o755),(f"hufu{ext}",base / f"hufu{ext}",0o755)]
    if os_name=="windows" and arch=="amd64":
        if meta.get("core")!="dll":
            raise ValueError("Windows x64 release must use the DLL host architecture")
        for dll in ("hufu-cli-core.dll","hufu-desktop-core.dll" if edition=="desktop" else "hufu-web-core.dll"):
            if not (base/"runtime"/dll).is_file():
                raise ValueError(f"required core DLL missing: {dll}")
    for name in ("resources", "config", "docs", "runtime", "agent-skill"):
        directory = base / name
        if directory.is_dir():
            for file in sorted(directory.rglob("*")):
                if file.is_file():
                    entries.append((file.relative_to(base).as_posix(),file,0o644))
    for name in ("distribution.json","READ-ME.txt"):
        f=base/name
        if f.is_file():entries.append((name,f,0o644))
    entries.extend((name, base / name, 0o644) for name in ("README.md", "version.json"))
    # The manifest is an exact commitment to the final archive contents. Reject
    # stale loose builds and unknown/changed/missing files before packaging.
    manifest = json.loads((base/"version.json").read_text(encoding="utf-8"))
    expected = {"product":"Hufu", "version":release_version(), "platform":f"{os_name}-{arch}",
                "edition":folder, "dataVersion":data_version(),
                "minLauncherVersion":launcher_version(), "channel":channel(release_version())}
    if any(manifest.get(k)!=v for k,v in expected.items()):
        raise ValueError("version.json does not match requested release/target")
    packed = {}
    for name, source, _ in entries:
        if name == "version.json":
            continue
        if name in packed or not source.is_file() or source.is_symlink():
            raise ValueError(f"missing, duplicate or non-regular archive member: {name}")
        with source.open("rb") as data:
            packed[name] = hashlib.file_digest(data,"sha256").hexdigest()
    if manifest.get("files") != packed:
        raise ValueError("version.json file digests differ from the actual archive")
    if manifest.get("replace") != sorted(n for n in packed if managed_replace(n, folder)):
        raise ValueError("version.json replacement list differs from the managed file policy")
    if os_name=="windows" and edition=="desktop" and "runtime/hufu-updater.exe" not in packed:
        raise ValueError("missing independent desktop updater")
    if not (base/"resources/web/index.html").is_file():
        raise ValueError("missing external web assets")
    # Data, absolute machine shortcuts, and temporary runtime files are never archived.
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


def build(target, root, output):
    """Build loose editions into a temporary target-specific directory."""
    os_name, arch = target.split("-")
    subprocess.run([sys.executable, str(root/"scripts/build_loose.py"), os_name, arch, "--output", str(output)],
                   check=True,cwd=root)


def publish_immutable(source, destination):
    # An existing release file may be reused only if its bytes match exactly.
    # Power loss must never produce a partial visible archive.
    if destination.exists():
        with source.open("rb") as a, destination.open("rb") as b:
            if hashlib.file_digest(a, "sha256").digest() != hashlib.file_digest(b, "sha256").digest():
                raise ValueError(f"refusing to replace an existing release artefact: {destination.name}")
        return
    # Staging is on the same filesystem. Hard-link gives atomic no-replace
    # semantics, including concurrent local release attempts.
    os.link(source, destination)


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
        publish_immutable(archive, destination)
        publish_immutable(stage / f"{filename}.sha256", out / f"{filename}.sha256")
    return destination


def package(target, out, package_root, folder):
    prefix = f"hufu-{release_version()}-{target}"
    entries = release_entries(target, package_root, folder)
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
        publish_immutable(archive, destination)
        publish_immutable(manifest, out / manifest.name)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "targets",
        nargs="*",
        choices=(*TARGETS, "agent-skill"),
        metavar="{windows,linux,darwin}-{amd64,arm64}|agent-skill",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts")
    parser.add_argument("--all", action="store_true", help="build and package every target")
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="package the latest loose editions from dist/ instead of building them",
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
                print("    separate windows desktop and web archives; both contain CLI and external resources")
            elif target != "agent-skill":
                print("    web archive with CLI and external resources")
        print("nothing written (dry run)")
        return

    failures = []
    for target, skip_build in plan:
        try:
            if target == "agent-skill":
                print(packaged_skill_archive(out, version))
                continue
            if skip_build:
                for edition, folder in editions(target):
                    print(package(edition, out, ROOT/"dist", folder))
            else:
                with tempfile.TemporaryDirectory(prefix="hufu-release-target-") as temp:
                    package_root=Path(temp)
                    build(target, ROOT, package_root)
                    for edition, folder in editions(target):
                        print(package(edition, out, package_root, folder))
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
