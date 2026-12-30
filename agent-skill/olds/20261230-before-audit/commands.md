# Command reference — v0.1.0

All names, flag types, aliases, and usage forms below were checked against the real CLI help on 2026-12-01. Required-value semantics and output behavior are additionally source-confirmed where marked. `[flags]`/`[command]`/`[args...]` are help notation, not literal arguments.

## Root and shared flags

Usage: `hufu [command]`. Root commands: `bind`, `completion`, `connect`, `exec`, `git-helper`, `help`, `status`, `trust`.

| Flag | Type / default | Meaning |
| --- | --- | --- |
| `--data-dir` | string / empty | Client configuration directory. Source-confirmed fallback: `HUFU_DATA_DIR`, then OS user config directory plus `hufu`. This is not a private-key export path. |
| `--identity-file` | string / empty | Explicit encrypted identity path. Requires `--identity-passphrase-file`; never overwrites an existing identity. |
| `--identity-passphrase-file` | string / empty | Existing owner-only regular file containing the passphrase (Linux: mode `0600`). Requires `--identity-file`. Do not read or echo its contents. |
| `--server` | string / `HUFU_SERVER` or empty | Hufu tunnel `host:port`, not the Admin HTTPS URL. |
| `--spki-pin-only` | bool / false | Explicitly allow a hostname mismatch when the SPKI pin is verified. Do not enable as an automatic retry. |
| `--timeout` | duration / `15s` | Connection and control-request timeout, not an overall child-process deadline. |
| `--help`, `-h` | bool | Show help. Available at every command node. |
| `--version`, `-v` | bool | Print `v0.1.0`; root only, not inherited. |

The four configuration flags are inherited by child commands, except that `trust add` defines its own required `--server`. Put that endpoint after `trust add`; setting only the root endpoint does not supply the leaf's required flag. The complete inheritance and alias inventory is in [cli-contract.tsv](cli-contract.tsv).

## bind

Usage: `hufu bind [flags]`. No positional arguments.

| Local flag | Type | Meaning |
| --- | --- | --- |
| `--json` | bool | Emit binding code and pending status as JSON. |
| `--help`, `-h` | bool | Help for bind. |

Source-confirmed: requires a tunnel endpoint and an already verified pin. The CLI owns device-key creation/loading, the 32-byte challenge request, and Ed25519 proof-of-possession. Do not manually manufacture protocol fields or pass them as flags. Success returns an 8-digit short code with `status: pending`; an authorized server operator must approve it. Approval does not add resource policies.

## connect

Usage: `hufu connect <access-code> [flags]`. One command replaces the `trust add` + `bind` pair: it verifies the access code, pins the tunnel SPKI it carries, and requests enrollment.

| Flag | Type | Meaning |
| --- | --- | --- |
| `--json` | bool | Emit the access result as JSON. |

The access code (shape `HU1-…`) is the only trust source and must come from the server's local display out of band; never take it from a network message. A code whose pin disagrees with an already pinned server is refused rather than overwriting the existing pin — rotating a server certificate is an explicit `hufu trust add` decision. Success means the enrollment request is pending, **not** that the device is approved or authorized; approval and an explicit policy grant still follow.

## status

Usage: `hufu status [flags]`. No positional arguments.

| Local flag | Type | Meaning |
| --- | --- | --- |
| `--connect` | bool | Probe the server through a pinned TLS control session. Requires an endpoint. |
| `--json` | bool | Emit the readiness object described in [json-output.md](json-output.md). |
| `--help`, `-h` | bool | Help for status. |

Without `--connect`, this is a local-readiness inspection. Source-confirmed: a failed connection probe can still produce exit 0 and `connection: unavailable`. A successful probe is not proof of permission to access any package or repository.

## exec

Usage as printed: `hufu exec [options] -- <npm|git> [args...] [flags]`. For actual calls, place all Hufu flags before `--`; arguments after it belong exclusively to the child. At least one positional argument (the executable) is required.

| Local flag | Type / default | Meaning |
| --- | --- | --- |
| `--provider` | string / `HUFU_PROVIDER` or empty | Managed provider identifier; source-confirmed required. |
| `--scope` | string / `HUFU_NPM_SCOPE` or empty | Managed npm scope, e.g. `@organization`; required for npm. |
| `--upstream` | string / `HUFU_GIT_UPSTREAM` or empty | Managed Git HTTPS base URL to rewrite; required for Git. |
| `--allow-publish` | bool / false | Explicitly allow local npm publish forwarding; server policy still applies. |
| `--allow-push` | bool / false | Explicitly allow local Git push forwarding; server policy still applies. |
| `--help`, `-h` | bool | Help for exec. |

Source-confirmed: only npm/Git executables are supported, including their `.exe`/`.cmd`/`.bat` names. The Git upstream must be HTTPS with a host, without userinfo, query, or fragment. It is a rewrite target for an existing provider, not permission to connect to an arbitrary upstream. npmrc/Git configuration and the authenticated loopback bridge exist only for the child lifetime. Child stdout/stderr stream through; there is no wrapper `--json`. Child nonzero exit codes propagate; interruption maps to 130.

## git-helper

Usage: `hufu git-helper <get|store|erase> [flags]`. Exactly one action is required. Only local flag: `--help`/`-h` (bool). There is no `--json`.

Source-confirmed credential protocol: Git supplies newline-separated `protocol=https`, `host`, and `path` on stdin, terminated by an empty line. For a permitted `get`, stdout is `username=x-access-token` and `password=<short_token>`, followed by an empty line. This is a short-lived GitHub App credential, never an upstream PAT. `store`/`erase` are no-op: no storage, server connection, or forwarding to another helper. Leave credential stdout directly connected to Git; do not print, capture, or persist it. The helper caps its operation at 30 seconds; the shared connection/control timeout defaults to 15 seconds. Helper installation depends on the operator's approved Git configuration; this package does not instruct global configuration changes.

## trust / trust add

Parent usage: `hufu trust [command]`; only child is `add`. Parent local flag: `--help`/`-h`. Leaf usage: `hufu trust add [flags]`; no positional arguments.

| Leaf local flag | Type | Meaning |
| --- | --- | --- |
| `--server` | string | Required tunnel `host:port`, supplied after `trust add`. |
| `--pin` | stringArray | Required out-of-band verified `sha256:<hex>` SPKI fingerprint; repeat the flag for rotation. |
| `--json` | bool | Emit `{"trusted":true}` on success. |
| `--help`, `-h` | bool | Help for add. |

Never substitute `admin_spki` for `tunnel_spki`. See [safety.md](safety.md) before changing trust.

## completion

Parent usage: `hufu completion [command]`. Children: `bash`, `fish`, `powershell`, `zsh`. It prints shell completion scripts, not JSON. Parent local flag: `--help`/`-h`.

| Child | Exact help usage | Child local flags |
| --- | --- | --- |
| bash | `hufu completion bash` | `--help`/`-h`, `--no-descriptions` (both bool) |
| fish | `hufu completion fish [flags]` | `--help`/`-h`, `--no-descriptions` (both bool) |
| powershell | `hufu completion powershell [flags]` | `--help`/`-h`, `--no-descriptions` (both bool) |
| zsh | `hufu completion zsh [flags]` | `--help`/`-h`, `--no-descriptions` (both bool) |

`--no-descriptions` disables completion descriptions. All four inherit the shared configuration flags. The bash usage line omits `[flags]` although its flag table lists them; the verifier preserves the real help form. Agents should inspect output rather than automatically executing a generated script or modifying a shell profile.

## help

Usage: `hufu help [command] [flags]`; command is an optional command path, e.g. `hufu help trust add`. Local flag: `--help`/`-h` (bool); four shared configuration flags are inherited. This is Cobra help text, not JSON. `hufu <command> --help` is the preferred non-mutating syntax check.
