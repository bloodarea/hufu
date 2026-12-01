# Hufu Agent Skill — v0.1.0

Copy this entire directory as the distributable Skill package. Start with [SKILL.md](SKILL.md); no source checkout, internal document, or source import is needed to use it. An independently obtained matching `hufu` executable, existing Hufu deployment, approved device/resource policies, and operator-verified tunnel pin are external prerequisites, not supplied credentials.

| File | Purpose |
| --- | --- |
| [SKILL.md](SKILL.md) | Agent entrypoint and safe decision sequence. |
| [commands.md](commands.md) | All seven root commands, descendants, positional forms, and every flag. |
| [json-output.md](json-output.md) | Exact success-output fields and limitations. |
| [safety.md](safety.md) | Credential, capability, approval, and dual-SPKI boundaries. |
| [cli-contract.tsv](cli-contract.tsv) | Frozen machine-readable CLI declaration; `|`-delimited despite the conventional `.tsv` suffix. |
| [examples/workflow.md](examples/workflow.md) | Successful receipt-derived command forms and prerequisite handling. |
| [examples/commands.tsv](examples/commands.tsv) | Five portable argv templates; `|`-delimited. |
| [examples/help-check.sh](examples/help-check.sh) | Standalone help-only template assembly check. |
| [tests/verify.sh](tests/verify.sh) | Maintainer acceptance tests against an explicitly supplied CLI and verifier. |
| [evidence/verification.md](evidence/verification.md) | Measurements, provenance, and exact rerun instructions. |
| [olds/README.planned.md](olds/README.planned.md) | Archived original planning stub; not operational guidance. |

## Consumer syntax check

Requires POSIX `sh`, standard text utilities, and the Hufu binary. It does not contact a server:

```sh
sh /path/to/agent-skill/examples/help-check.sh /absolute/path/to/hufu
```

## Maintainer consistency check

From the source checkout, `sh scripts/verify-agent-skill.sh` builds the real CLI and checks every help node recursively. No Node/Python package or service is required. `HUFU_BIN` can select an already-built executable; `HUFU_SKILL_DIR` can select a detached copy. The checker compares the frozen contract with real command names, usage, local/inherited flags, types, short aliases, and version; any difference is printed with nonzero exit. Root `--help`/`--version` are utility flags; the four persistent configuration flags are listed separately in the receipt.

```sh
HUFU_BIN=/tmp/hufu.exe sh scripts/verify-agent-skill.sh
sh agent-skill/tests/verify.sh /tmp/hufu.exe "$PWD/scripts/verify-agent-skill.sh"
```

`--print-surface` on the verifier prints a measured candidate contract for **manual review**. It does not update this package and is not a verification pass. Update the Skill only after the CLI is frozen, and keep its version equal to `hufu --version`.
