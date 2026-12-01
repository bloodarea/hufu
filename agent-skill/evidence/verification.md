# Verification and provenance

Date: 2026-12-01. Platform: Windows, Go 1.27.3, POSIX shell supplied by Git Bash. Skill and CLI version: `v0.1.0`.

## Scope and version

The requested deliverables live in this package and the source-tree verifier. The team lead additionally authorized the smallest CLI version fix: a root Cobra `Version: "v0.1.0"` field and a version-output template. No bind/exec/git-helper logic was changed. Before that fix, `hufu --version` returned `unknown flag: --version` with exit 1; afterwards it printed `v0.1.0` with exit 0. Seven root commands and four persistent configuration flags remain the same; Cobra additionally exposes root `--version`/`-v` as expected.

## What was measured from help

Freshly built real CLI help supplied the root command list, every descendant, exact usage strings, every local/inherited long flag, value type, and short alias. All 13 nodes were visited: root, bind, completion, exec, git-helper, help, status, trust, trust add, and completion bash/fish/powershell/zsh. The JSON flag exists only on bind/status/trust add. The timeout help reports the 15s default. The complete declarations are in [cli-contract.tsv](../cli-contract.tsv).

The checker recursively parses `Available Commands`, `Usage`, `Flags`, and `Global Flags`; it does not use the expected manifest to choose which nodes to inspect. Sorting and diffing detect both missing and extra declarations. Help environment defaults are normalized by unsetting endpoint/provider/scope/upstream environment variables. The version comparison separately checks both the contract and SKILL front matter.

Measured positive receipt:

```text
PASS version: v0.1.0 (SKILL.md = CLI)
PASS root commands: bind / completion / exec / git-helper / help / status / trust
PASS root persistent flags: --data-dir / --server / --spki-pin-only / --timeout
PASS help nodes: 13 (root + all descendants); commands/usage/local+inherited flags/types/aliases diff: zero
```

## What did not come from help

Help does not expose JSON schemas, credential lifecycle, identity fallback behavior, required-argument validation, or all output/exit semantics. These were confirmed by reading the CLI serializers/handlers, the PinSet serializer, and the credential helper implementation, rather than inferred as help facts. Fresh isolated local probes additionally observed `trust add --json`, non-connecting `status --json`, and empty successful stdout from `git-helper store`/`erase`.

The successful server-backed examples derive from the supplied 148-line real CLI receipt (`internal/runtime/cli_e2e_receipt.log` in the originating source checkout, read in full). That source file is **not needed by this package**. The receipt records:

| Original receipt lines | Observation reproduced in this package |
| --- | --- |
| 23 | Distinct `admin_spki` and `tunnel_spki`, with Admin and tunnel addresses. |
| 25–32 | trust add and bind JSON both exit 0; pending approval code returned. |
| 40–53 | Authorized server operator lists/approves; active device still has zero policies. |
| 57–73 | Connected status success and complete JSON object. |
| 74–78 | npm view returns 1.0.0; one registered-origin proxy request. |
| 96–100 | Git ls-remote exits 0; two registered-origin proxy requests. |

No fresh live bind, operator approval, npm network request, Git network request, or git-helper get was performed for this documentation task. Examples preserve the measured command structures; transient paths/endpoints are parameterized and secrets/short codes omitted. The `.invalid` upstream and example provider/scope names describe isolated fixtures, not real public services.

**Supplemental inference and guidance:** the recommended ordering, explicit stop/escalation decisions, placeholder substitution, and permission reminders are editorial operating guidance derived from the security contract and measured behavior. They are not new CLI features. Required deployment values must come from an operator; this package does not claim a runnable production deployment or invent a provider, trust root, JSON field, or protocol flag.

## Detached-directory proof

The reproducible acceptance script makes a fresh OS temporary directory, copies this entire package into it, changes the working directory to that temporary directory, and runs only the copied `examples/help-check.sh` with an explicitly supplied Hufu binary. That helper reads only copied SKILL version and command templates; it never locates the repository or reads source files. It assembles five argv lists and checks their Hufu arguments through help: trust add, bind, status, npm exec, Git exec. It strips child argv at `--` before injecting `--help`, so it cannot accidentally run the child. Fake help-only values are not operational trust.

Measured first detached copy: `C:/Users/Administrator/AppData/Local/Temp/tmp.Obq1EsqC42/agent-skill`. The copy was removed by cleanup. Result: all five help checks PASS, version matches, no network/enrollment/trust mutation. This proves standalone assembly and Hufu syntax, not child-tool flag semantics, server reachability, or authorization.

The same acceptance script verifies the detached manifest and tests eight temporary-only mutations: missing command, missing flag, invented flag, wrong flag type, wrong short alias, changed positional usage, changed contract version, and changed SKILL version. Every mutation returned nonzero and printed the difference. Original package files were not mutated. A fresh fake-endpoint local trust/status probe writes only public dummy pin configuration to the temporary directory and cleans it up.

## Reproduce

In the source checkout, with Go and standard shell utilities available:

```sh
go build -o /tmp/hufu.exe ./cmd/hufu
/tmp/hufu.exe --version
sh scripts/verify-agent-skill.sh
HUFU_BIN=/tmp/hufu.exe sh scripts/verify-agent-skill.sh
sh agent-skill/tests/verify.sh /tmp/hufu.exe "$PWD/scripts/verify-agent-skill.sh"
go test ./cmd/hufu/...
go vet ./cmd/hufu/...
gofmt -l cmd/hufu
```

Fresh task-local CLI tests, vet, and formatting passed. An initial full `go build ./...` and `go test ./...` passed; immediately following them, a shared-workspace `scripts/check.sh` run observed concurrent edits outside this task in runtime admin files (undefined new Runtime fields and four not-yet-formatted files). This was reported to their owner through the lead; no runtime code was changed by this task. Final regression status is recorded in the retained receipts rather than assuming an in-progress shared tree is stable.

After the runtime owner finished those separate edits, the complete final regression chain returned exit 0: `go build ./...`, `go test ./...`, `go vet ./...`, `sh scripts/check.sh`, `sh scripts/verify-agent-skill.sh`, and `hufu --version`. The guard reports proxy/log/docs/header checks, whole-repo vet, formatting, and diff checks all PASS. The CLI still reports v0.1.0, all seven root commands, all four persistent flags, and zero differences across 13 help nodes.

Retained raw receipts: [CLI consistency](cli-consistency.log), [detached copy and eight negative tests](standalone-and-negative.log), and [final whole-repo regression](final-regression.log). The command chain generating the final regression receipt completed with exit 0; its build and standalone vet steps are silent on success. Consumers need none of these source-checkout commands for ordinary Skill use.
