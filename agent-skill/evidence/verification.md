# Verification and provenance

Review date: 2026-12-30. CLI compatibility: v0.1.0. Baseline source HEAD: 4e45458 (the existing Windows x64 CLI built before the docs-only banner changes). This is a source-level Skill correction; it does not replace or republish the immutable v0.1.0 release.

## Findings and corrected results

The previous Skill was stale despite having the correct version string. Running its original verifier against the real Windows CLI returned exit 1: model/download and lease/exec were missing, git-helper --allow-push was absent, and exec usage omitted twine. Additional prose missed the normal connect flow, fixed JSON schemas, the other registries, serve, and lease lifecycles.

The corrected manifest was extracted from real help. New checks returned exit 0:

- 10 root commands, six persistent configuration flags, 21 measured help nodes, 227 declaration rows; no differences in command paths, usage, flag names/types/aliases/inheritance and version.
- 16 detached help-only argv templates, including first-time connect, npm/Git/PyPI/Cargo, publish/push intent, OCI serve, model download, lease exec/issue/revoke and git-helper. Child args are documented but deliberately not executed by help. This does not prove actual upstream or policy access.
- Eight contract mutations (missing command/flag, invented flag, wrong type/alias/usage/version, Skill version) rejected. Added fail-closed examples check; no direct managed operations or writes without explicit local flags. Local trust/status fake endpoint and git-helper store/erase no-op probes passed in an isolated temp configuration. First Windows run hit an unwritable temporary path; rerun using project-local isolated temp completed exit 0. No real enrollment or network request was made by the help/contract verification.
- Real Go unit/integration tests on Windows: cmd/hufu, internal/bridge, internal/gitexec, internal/githelper and full internal/runtime all exit 0. These exercise scoped proxy and negative approval/policy/credential paths, wrong pin refusal, managed model validation, task lease issue/revoke and unauthorized lease denial via isolated test dependencies. They do not establish a live production grant or the behavior of an arbitrary Agent with unrestricted host access.

The former December 1 verification observed an isolated successful trust add, bind, operator approval, connected status, npm view and Git ls-remote. It is historical, not a claim of a live rerun on December 30. The maintainer archive contains the original verification text and the source tree retains its historical logs; a consumer does not need them.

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
go test -count=1 -tags 'nogui,purego' ./cmd/hufu/... ./internal/bridge/... ./internal/gitexec/... ./internal/githelper/... ./internal/runtime
```

On Windows, use a writable isolated temp directory when the system temp is unavailable. These tests must not use real user secrets, enroll into production, or run public downloads. The release workflow requires the CLI/Skill checks before packaging; no GitHub workflow run is claimed here. No technical guarantee that a Skill can sandbox an arbitrary host process: enforce host egress/tool restrictions independently if required.
