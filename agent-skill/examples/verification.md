# Verification and provenance

Review date: 2026-12-30. CLI compatibility: v0.2.0. Baseline source HEAD: d62d818, the final code commit before the v0.2.0 version bump. The CLI command surface is unchanged from v0.1.0; this package accompanies the v0.2.0 release.

## Findings and corrected results

The v0.1.0 audit corrected a stale Skill that failed comparison against the real CLI. Re-extracting the manifest for v0.2.0 from the real Windows x64 CLI built from source returned exit 0:

- 11 root command entries (including Cobra's built-in `help` and `completion`), six persistent configuration flags, 21 measured help nodes, and 227 declaration rows; no differences in command paths, usage, flag names, types, aliases, inheritance, and version (`v0.2.0`).
- 16 detached help-only argv templates, including first-time connect, npm/Git/PyPI/Cargo, publish/push intent, OCI serve, model download, lease exec/issue/revoke and git-helper. Child arguments are documented but deliberately not executed by help. This does not prove actual upstream or policy access.
- Eight contract mutations (missing command/flag, invented flag, wrong type/alias/usage/version, Skill version) were rejected. The fail-closed examples check and fresh local non-connecting JSON/no-op probes passed in an isolated temporary configuration. The local trust/status probe uses a fake public pin and makes no network connection. No real enrollment or network request was made by the help/contract verification.
- Real Go unit/integration tests on Windows (`go test -tags nogui,purego ./...`) and the Web console tests (`node --test web/tests/*.test.mjs`) exited 0. These cover scoped proxy and negative approval/policy/credential paths, wrong pin refusal, managed model validation, task lease issue/revoke and unauthorized lease denial via isolated test dependencies. They do not establish a live production grant or the behavior of an arbitrary Agent with unrestricted host access.

The earlier December 30 verification for v0.1.0 is archived under the maintainer archive; a consumer does not need it. The original December 1 verification observed an isolated successful trust add, bind, operator approval, connected status, npm view and Git ls-remote. It is historical, not a claim of a live rerun for v0.2.0.

## Run checks

With the trusted CLI on the computer and POSIX shell:

```sh
hufu --version
sh examples/help-check.sh /absolute/path/to/hufu
```

From the source checkout:

```sh
HUFU_BIN=/absolute/hufu sh scripts/verify-agent-skill.sh
sh agent-skill/tests/verify.sh /absolute/hufu "$PWD/scripts/verify-agent-skill.sh"
go test -count=1 -tags 'nogui,purego' ./...
node --test web/tests/*.test.mjs
```

On Windows, use a writable isolated temp directory when the system temp is unavailable. These tests must not use real user secrets, enroll into production, or run public downloads. The release workflow requires the CLI/Skill checks before packaging. No technical guarantee that a Skill can sandbox an arbitrary host process: enforce host egress/tool restrictions independently if required.
