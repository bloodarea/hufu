---
name: hufu
description: Use the frozen Hufu CLI to enroll an approved device, inspect readiness, and run scoped npm or Git operations without exporting upstream credentials.
version: v0.1.0
---

# Hufu client skill

Use this package when a user asks to use an existing Hufu deployment. It is self-contained: the Hufu executable of the version above and the operator-supplied deployment values are the only external requirements. Run `hufu --version` first; if the version differs, stop and obtain matching instructions or review the real help. This package grants no permissions and introduces no new trust authority.

## Read in this order

1. [Safety](safety.md): trust, credential handling, and write authorization.
2. [Command reference](commands.md): every command, positional argument, and flag.
3. [JSON output](json-output.md): actual field names and output limitations.
4. [Workflow](examples/workflow.md): receipt-backed enrollment and read operations.

The root commands are `bind`, `completion`, `connect`, `exec`, `git-helper`, `help`, `lease`, `serve`, `status`, and `trust`. The persistent configuration flags are `--data-dir`, `--identity-file`, `--identity-passphrase-file`, `--server`, `--spki-pin-only`, and `--timeout`. Root utility flags are `--help`/`-h` and `--version`/`-v`. Do not invent flags from another tool's interface.

**Measured JSON support:** `status --json`, `bind --json`, and `trust add --json` only. This was checked with each command's real `--help`. `exec` and `git-helper` have no `--json`; the former streams child output and the latter speaks Git's credential protocol. `trust` is a parent, and `completion`/`help` are Cobra utility commands without JSON output.

## Required decision sequence

1. Obtain the tunnel `host:port`, an out-of-band verified **tunnel** SPKI pin, and a dedicated client configuration directory from the operator. Never trust a pin taken only from the connection being authenticated.
2. Use the OS keyring by default. Only use both encrypted-identity flags when the operator has explicitly selected that backend and supplied an owner-only passphrase file. Never read its contents into chat. Record the verified pin with `trust add`; run `bind --json` and present the short approval code to the authorized operator. Never approve a device automatically or treat approval as policy authorization.
3. The operator approves the pending request and independently grants the required provider/resource/action policy. Use `status --connect --json` to inspect connectivity; parse `connection`, not just exit code. `trusted: true` alone means a local pin exists.
4. For an already authorized read, use `exec --provider ... --scope ... -- npm ...` or `exec --provider ... --upstream ... -- git ...`. Always include `--` before the child executable. Provider IDs and upstreams must refer to an existing administrator-managed provider.
5. Only add `--allow-publish` or `--allow-push` after explicit authorization for that write. These flags enable local forwarding; they do not override server policy.
6. Preserve normal cleanup: do not save or reuse a loopback `local_cap`, modify global npm/Git configuration, or extract credential-helper output into files or logs.

## Evidence and maintenance

[CLI contract](cli-contract.tsv) is the complete machine-readable declaration of command paths, usage, flag types, short aliases, inheritance, and version. [Evidence](evidence/verification.md) distinguishes fresh measurements from receipt-derived examples and source-confirmed behavior. No protocol payload field is a CLI flag.

Maintainers run `sh scripts/verify-agent-skill.sh` in the source checkout, or set `HUFU_BIN` to an installed executable. The source-tree verifier is not needed to consume this directory. A portable consumer can run `sh examples/help-check.sh /absolute/path/to/hufu` from any directory to assemble and validate the bundled command templates without contacting a server. This is a syntax/help check, not an enrollment or authorization test.
