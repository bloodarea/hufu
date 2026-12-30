#!/usr/bin/env python3
"""Validate the single Go product version and release-facing contract mirrors."""
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?"
    r"(?:\+([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?",
    re.ASCII,
)

def parse(value):
    m = SEMVER.fullmatch(value)
    if not m:
        raise ValueError("invalid bare SemVer version")
    pre = m[4].split(".") if m[4] else []
    if any(part.isdigit() and len(part)>1 and part.startswith("0") for part in pre):
        raise ValueError("invalid numeric prerelease identifier")
    return m

def channel(value):
    m = parse(value)
    if not m[4]:
        return "stable"
    pre = m[4].split(".")
    if len(pre)==2 and pre[0] in ("alpha", "beta", "rc") and pre[1].isdigit() and int(pre[1])>0:
        return pre[0]
    raise ValueError("unsupported Hufu release channel")

def _constant(name):
    go = (ROOT / "internal/version/version.go").read_text(encoding="utf-8")
    m = re.search(r'^const '+name+r' = "([^"]+)"$',go,re.MULTILINE)
    if not m:
        raise ValueError("missing canonical version constant: "+name)
    parse(m[1])
    return m[1]

def product_version(skill_dir=None):
    value = _constant("Version")
    channel(value)
    skill_dir = skill_dir or (ROOT / "agent-skill")
    skill = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
    contract = (skill_dir / "cli-contract.tsv").read_text(encoding="utf-8")
    expected = "v"+value
    declared = re.findall(r"^version: (\S+)$",skill,re.MULTILINE)
    rows = [r for r in contract.splitlines() if r.startswith("version|")]
    if declared != [expected] or rows != ["version|"+expected]:
        raise ValueError("Agent Skill/CLI contract does not match the canonical product version")
    return value

def launcher_version():
    return _constant("LauncherVersion")

def data_version():
    files = sorted((ROOT / "migrations").glob("*.sql"))
    numbers = [int(p.name.split("_",1)[0]) for p in files]
    if numbers != list(range(1,len(files)+1)):
        raise ValueError("database migrations are not numbered contiguously")
    return len(files)

if __name__=="__main__":
    try:
        print(product_version(Path(sys.argv[1]) if len(sys.argv)==2 else None))
    except (OSError,ValueError) as err:
        print("version: "+str(err),file=sys.stderr)
        raise SystemExit(1)
