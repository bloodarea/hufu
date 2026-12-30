# Hufu Agent Skill — v0.2.0 CLI compatibility

Install the complete consumer package under your Agent's skill directory, with [SKILL.md](SKILL.md) as its entry point. Obtain the matching Hufu executable separately from the operator or trusted distribution. In a Windows bundle keep hufu.exe beside its runtime folder. No source checkout or operator secrets are required by the Skill itself.

The intended outcome: a first-time Agent can enroll safely, use a previously enrolled device, select a managed provider/action, execute supported native tools, and stop on authorization or routing failure. Every managed resource must use Hufu authorization, never an alternate direct path. The Skill is not an OS sandbox.

| File | Purpose |
| --- | --- |
| [SKILL.md](SKILL.md) | Mandatory fail-closed decision sequence and route selection |
| [commands.md](commands.md) | Actual CLI command surface, flags, driver semantics and limitations |
| [json-output.md](json-output.md) | JSON schemas, exit semantics and safe parsing |
| [safety.md](safety.md) | No bypass and credential handling requirements |
| [examples/workflow.md](examples/workflow.md) | POSIX/PowerShell onboarding, read/write, OCI/model/lease and error handling |
| [cli-contract.tsv](cli-contract.tsv) | Pipe-delimited measured command and flag manifest |
| [examples/commands.tsv](examples/commands.tsv) | Help-only argv templates |
| [examples/help-check.sh](examples/help-check.sh) | Detached help check (POSIX sh) |
| [examples/verification.md](examples/verification.md) | Test scope and verified limits |

Consumer syntax check (no network or enrollment):

```sh
sh /path/to/agent-skill/examples/help-check.sh /absolute/path/to/hufu
```

Source maintainers: run `sh scripts/verify-agent-skill.sh` (HUFU_BIN can select an installed executable) and `sh agent-skill/tests/verify.sh /absolute/hufu /absolute/scripts/verify-agent-skill.sh`. The verifier recursively measures command names/usage, local and global flags/types/aliases and version. `--print-surface` emits a candidate only, not a PASS. Archive old guidance, keep contract/current executable synchronized, and never replace a published release archive under the same version.
