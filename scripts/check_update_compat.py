#!/usr/bin/env python3
"""Exercise the *released* v0.1.0 ZIP extractor against a candidate desktop archive.

Without an argument this uses synthetic executable bytes and the actual packaging
layout. With an argument it verifies a built ZIP, still without running any app.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import build_loose
import release

ROOT = Path(__file__).resolve().parents[1]
OLD = "9c3b985"  # v0.1.0 published commit, not the current updater


def old_file(name):
    return subprocess.check_output(["git", "show", f"{OLD}:{name}"], cwd=ROOT)


def main():
    with tempfile.TemporaryDirectory(prefix="hufu-old-updater-") as temp:
        work = Path(temp)
        if len(sys.argv) > 1:
            archive = Path(sys.argv[1]).resolve(strict=True)
        else:
            base = work / "fixture"
            folder = base / "windows"
            (folder / "runtime").mkdir(parents=True)
            for name in ("hufud-desktop.exe", "hufu.exe", "runtime/hufu-cli-core.dll",
                         "runtime/hufu-desktop-core.dll", "runtime/hufu-updater.exe"):
                (folder / name).write_bytes(("synthetic executable fixture " + name).encode())
            build_loose.layout(folder, "windows", "amd64", "windows", dll=True)
            archive = release.package("windows-desktop-amd64", work / "archive", base, "windows")
        module = work / "validator"
        for name in ("go.mod", "go.sum", "internal/update/manifest.go", "internal/update/path_other.go",
                     "internal/update/path_windows.go", "internal/version/version.go"):
            path = module / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(old_file(name))
        migrations = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", OLD, "migrations/"], cwd=ROOT).decode().splitlines()
        schema = sum(name.endswith(".sql") for name in migrations)
        assert schema > 0
        (module / "internal/update/compat_test.go").write_text(
            """package update
import ("os"; "strconv"; "path/filepath"; "testing")
func TestReleasedValidator(t *testing.T) {
 schema, err := strconv.Atoi(os.Getenv("COMPAT_SCHEMA")); if err != nil { t.Fatal(err) }
 _, err = extract(os.Getenv("COMPAT_ZIP"), filepath.Join(t.TempDir(), "verified"), os.Getenv("COMPAT_TARGET"), schema)
 if err != nil { t.Fatal(err) }
}
""", encoding="utf-8")
        env = dict(os.environ, CGO_ENABLED="0", GOWORK="off", COMPAT_ZIP=str(archive),
                   COMPAT_SCHEMA=str(schema), COMPAT_TARGET=release.release_version())
        subprocess.run(["go", "test", "./internal/update", "-run", "^TestReleasedValidator$", "-v", "-count=1"],
                       cwd=module, env=env, check=True)
        print("Released v0.1.0 updater accepted complete candidate ZIP:", archive.name)


if __name__ == "__main__":
    main()
