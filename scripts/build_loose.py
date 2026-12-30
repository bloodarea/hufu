#!/usr/bin/env python3
"""Build the only distribution format: loose Web and native Windows editions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from product_version import channel, data_version, launcher_version, product_version

ROOT = Path(__file__).resolve().parents[1]
SKILL = ("README.md", "SKILL.md", "cli-contract.tsv", "commands.md", "json-output.md", "safety.md")

def digest(p):
    with p.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def go_build(working, env, target, package, tags=(), desktop=False):
    cmd = ["go", "build", "-buildvcs=false", "-trimpath", "-ldflags",
           "-s -w -H=windowsgui" if desktop else "-s -w",
           "-o", str(target)]
    if tags:
        cmd += ["-tags", ",".join(tags)]
    subprocess.run(cmd + [package], cwd=working, env=env, check=True)

def managed_replace(name, edition):
    # The helper and stable native hosts are validated but never replaced.
    return (edition == "windows" and
            (name in ("runtime/hufu-cli-core.dll", "runtime/hufu-desktop-core.dll",
                      "runtime/dependencies.txt", "distribution.json", "README.md")
             or name.startswith(("resources/", "docs/", "agent-skill/"))))


def layout(directory, os_name, arch, edition, dll=False):
    web = directory / "resources/web"
    web.mkdir(parents=True)
    shutil.copy2(ROOT / "web/index.html", web / "index.html")
    shutil.copytree(ROOT / "web/assets", web / "assets")
    if os_name == "windows":
        icons = directory / "resources/icons"
        icons.mkdir()
        kind = "desktop" if edition == "windows" else "server"
        for name, package in [(kind, "hufud"), ("cli", "hufu")]:
            for ext in ("png", "ico"):
                shutil.copy2(ROOT / "cmd" / package / "assets" / f"hufu-{name}.{ext}",
                             icons / f"hufu-{name}.{ext}")
    config = directory / "config"
    config.mkdir()
    shutil.copy2(ROOT / ".env.example", config / "hufu.env.example")
    docs = directory / "docs"
    docs.mkdir()
    shutil.copy2(ROOT / "deploy/INSTALL.md", docs / "INSTALL.md")
    shutil.copy2(ROOT / "README.zh.md", docs / "README.zh.md")
    skill = directory / "agent-skill"
    skill.mkdir()
    for name in SKILL:
        shutil.copy2(ROOT / "agent-skill" / name, skill / name)
    shutil.copytree(ROOT / "agent-skill/examples", skill / "examples")
    (skill / "evidence").mkdir()
    shutil.copy2(ROOT / "agent-skill/evidence/verification.md", skill / "evidence/verification.md")
    runtime = directory / "runtime"
    runtime.mkdir(exist_ok=True)
    dep = ("Requires installed Microsoft Edge WebView2 Runtime. Windows system libraries are loaded by the OS.\n"
           if edition == "windows" else "Headless server; no WebView2 installation required.\n")
    (runtime / "dependencies.txt").write_text(dep, encoding="utf-8")
    if os_name == "windows":
        # Both C++ hosts in the DLL editions are standalone entry points.
        # No script or shortcut ships in the portable distribution.
        if dll:
            (runtime / "dependencies.txt").write_text(
                "C++ EXE loads the corresponding Hufu core DLL in the same process. "
                "Retain the runtime folder next to the EXE. Windows supplies system DLLs. "
                + ("The desktop additionally requires installed WebView2.\n" if edition == "windows" else "\n"),
                encoding="utf-8")
    shutil.copy2(ROOT / "deploy/INSTALL.md", directory / "README.md")
    version = product_version()
    meta={"format": "loose", "platform": os_name, "architecture": arch, "edition": edition, "version": version}
    if dll:
        meta["core"]="dll"
    (directory / "distribution.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    manifest = {p.relative_to(directory).as_posix(): digest(p) for p in directory.rglob("*") if p.is_file()}
    release_manifest = {
        "product": "Hufu",
        "version": version,
        "platform": f"{os_name}-{arch}",
        "edition": edition,
        "dataVersion": data_version(),
        "minLauncherVersion": launcher_version(),
        "channel": channel(version),
        "files": dict(sorted(manifest.items())),
        "replace": sorted(n for n in manifest if managed_replace(n, edition)),
    }
    manifest_path = directory / "version.json"
    manifest_path.write_text(json.dumps(release_manifest, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    manifest["version.json"] = digest(manifest_path)
    (directory / "SHA256SUMS.txt").write_text("".join(f"{h}  {n}\n" for n, h in sorted(manifest.items())), encoding="utf-8")

def publish(stage, out):
    # Replace only documented distribution files, never databases, keys, or
    # user-modified obsolete resources; refuse a different target in place.
    target = json.loads((stage / "distribution.json").read_text())
    meta = out / "distribution.json"
    if meta.exists() and any(json.loads(meta.read_text()).get(k) != target[k] for k in ("format","platform","architecture","edition")):
        raise ValueError(f"different target already exists in {out}; choose another --output")
    old = out / "SHA256SUMS.txt"
    if old.is_file():
        for line in old.read_text(encoding="utf-8").splitlines():
            h, sep, name = line.partition("  ")
            p = out / name
            if sep and p.resolve().is_relative_to(out.resolve()) and p.is_file() and not p.is_symlink() and not (stage / name).exists():
                if digest(p) != h:
                    raise ValueError(f"obsolete package file modified: {name}")
                p.unlink()
    for p in stage.rglob("*"):
        if p.is_file():
            dest = out / p.relative_to(stage)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)
    print(out)

def build_windows_dll(staging, env):
    """Windows x64: tiny native launchers + genuine in-process Go shared libraries."""
    web=staging/"web"; desktop=staging/"windows"
    for package in (web,desktop):
        (package/"runtime").mkdir(parents=True)
    if os.name == "nt":
        cc=shutil.which("gcc"); cxx=shutil.which("g++"); objcopy=shutil.which("objcopy")
    else:
        cc=shutil.which("x86_64-w64-mingw32-gcc"); cxx=shutil.which("x86_64-w64-mingw32-g++")
        objcopy=shutil.which("x86_64-w64-mingw32-objcopy")
    if not cc or not cxx or not objcopy:
        raise ValueError("Windows DLL build requires MinGW-w64 GCC, G++ and objcopy")
    cenv={**env,"CGO_ENABLED":"1","CC":cc,"CXX":cxx}
    if os.name=="nt":
        compat=staging/"gcc-compat.exe"
        subprocess.run([cxx,"-Os","-s","-municode","-mconsole","-static-libgcc","-static-libstdc++",
                        "-o",str(compat),str(ROOT/"scripts/native/gcc_compat_windows.cpp")],check=True)
        cenv.update(CC=str(compat),HUFU_REAL_CC=cc,HUFU_REAL_OBJCOPY=objcopy)
    def dll(out,pkg,tags):
        subprocess.run(["go","build","-buildvcs=false","-buildmode=c-shared","-trimpath",
                        "-ldflags","-s -w","-tags",",".join(tags+["hufu_dll_core"]),
                        "-o",str(out),pkg],cwd=ROOT,env=cenv,check=True)
        # The C ABI is internal. Do not ship generated development headers.
        header=out.with_suffix(".h")
        if header.is_file():
            header.unlink()
    dll(web/"runtime/hufu-cli-core.dll","./cmd/hufu",[])
    dll(web/"runtime/hufu-web-core.dll","./cmd/hufud",["nogui","hufu_external_web"])
    dll(desktop/"runtime/hufu-desktop-core.dll","./cmd/hufud",["hufu_desktop_release","hufu_external_web"])
    source=ROOT/"scripts/native/host_windows.cpp"
    for folder,name,flag,icon in [
        (web,"hufu.exe","HUFU_CLI",ROOT/"cmd/hufu/hufu-icon_windows_amd64.syso"),
        (web,"hufud.exe","HUFU_WEB",ROOT/"cmd/hufud/hufu-icon_windows_amd64.syso"),
        (desktop,"hufud-desktop.exe","HUFU_DESKTOP",ROOT/"cmd/hufud/assets/hufu-desktop_windows_amd64.syso")]:
        subprocess.run([cxx,"-Os","-s","-municode","-mwindows" if flag=="HUFU_DESKTOP" else "-mconsole",
                        "-fno-exceptions","-fno-rtti","-ffunction-sections","-fdata-sections",
                        "-Wl,--gc-sections","-static-libgcc","-static-libstdc++","-D"+flag,
                        "-o",str(folder/name),str(source),str(icon),"-luser32",*(["-lshell32","-ladvapi32"] if flag=="HUFU_DESKTOP" else [])],check=True)
    # The independent updater waits for the desktop host to exit; never loads
    # credential-bearing core DLLs. Keep it alongside the runtime DLLs.
    go_build(ROOT, {**env, "CGO_ENABLED":"0"}, desktop/"runtime/hufu-updater.exe", "./cmd/hufu-updater")
    shutil.copy2(web/"hufu.exe",desktop/"hufu.exe")
    shutil.copy2(web/"runtime/hufu-cli-core.dll",desktop/"runtime/hufu-cli-core.dll")
    layout(web,"windows","amd64","web",dll=True)
    layout(desktop,"windows","amd64","windows",dll=True)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("os", choices=("windows","linux","darwin"))
    ap.add_argument("arch", choices=("amd64","arm64"))
    ap.add_argument("--output", type=Path, default=ROOT / "dist")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    product_version()
    out = args.output.resolve()
    editions = ["web"] + (["windows"] if (args.os,args.arch)==("windows","amd64") else [])
    for edition in editions:
        print(f"loose {args.os}-{args.arch} {edition}: {out/edition}")
    if args.dry_run:
        return
    env = {**os.environ,"GOOS":args.os,"GOARCH":args.arch,"CGO_ENABLED":"0"}
    ext = ".exe" if args.os == "windows" else ""
    with tempfile.TemporaryDirectory(prefix="hufu-loose-") as temp:
        staging = Path(temp)
        if (args.os,args.arch)==("windows","amd64"):
            build_windows_dll(staging,env)
        else:
            web=staging/"web";web.mkdir()
            go_build(ROOT,env,web/f"hufud{ext}","./cmd/hufud",
                     ["nogui","hufu_external_web"] + (["purego"] if args.os!="windows" else []))
            go_build(ROOT,env,web/f"hufu{ext}","./cmd/hufu")
            layout(web,args.os,args.arch,"web")
        for edition in editions:
            publish(staging/edition,out/edition)

if __name__ == "__main__":
    main()
