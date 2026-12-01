# Receipt-backed workflow

These command forms derive from a successful real-binary Windows run on 2026-12-01. The source receipt recorded trust add → bind → operator approval → connected status → npm view → Git ls-remote, all exit 0. Its ephemeral paths, address, pin, and approval code are deliberately replaced below. This task rechecked syntax with help; it did not rerun this network workflow. See [verification provenance](../evidence/verification.md).

## Supply deployment values

Use the matching `hufu` executable on PATH, or substitute its quoted absolute path. Commands below use POSIX shell syntax (Git Bash on Windows). In PowerShell, provide the same argv with PowerShell quoting; do not paste POSIX variable assignments unchanged.

Obtain `CLIENT_DIR` (configuration directory), `TUNNEL` (`host:port`), and `TUNNEL_PIN` (`sha256:` plus 64 hex characters) from the operator. Verify the **tunnel** pin independently. `NPM_CACHE` is a disposable npm cache directory. Variables below are assumed to be set to real deployment values; they are not literal CLI options.

The npm provider ID `cli-npm`, scope `@ctldisp`, package `@ctldisp/pkg`, Git provider ID `cli-git`, and `https://hufu-e2e.invalid/` come from the receipt's isolated fixture. They are not public services or guaranteed production resources. Before operational use, replace them with existing, explicitly authorized deployment values while preserving the demonstrated command structure. Never invent a provider or silently broaden a policy.

## 1. Establish verified tunnel trust

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" trust add --server "$TUNNEL" --pin "$TUNNEL_PIN" --json
```

Receipt result: `{"trusted":true}`, exit 0. The repeated server argument is intentional: the leaf has its own required flag. Pin persistence alone does not establish connectivity or approval.

## 2. Request binding, then wait for the operator

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" bind --json
```

Receipt result: an 8-digit string `code`, `status: pending`, and an `instruction` to request approval; exit 0. The transient code is intentionally not retained here. The agent passes it only to the authorized operator through the approved channel.

The source run's authorized operator used `hufud admin device list` and `hufud admin device approve <code>` with the correct server data/database environment. These are **server-side context from that run**, not client commands or permission to approve. Their full administrative configuration is outside this client Skill. Approval left the device active with **zero policies**. Separate explicit policy authorization was required for the read examples below.

## 3. Probe readiness

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" status --connect --json
```

Receipt result: `trusted: true`, `connection: connected`, `identity: present`, a device `fingerprint`, `secure_store`, `bind_flow`, and endpoint-keyed `trusted_pins`; exit 0. Check `connection` explicitly. Before approval the receipt's control Ping was rejected as `UNAUTHENTICATED`; binding did not bypass approval.

## 4. Read an authorized npm package through its registered provider

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider cli-npm --scope @ctldisp -- npm view @ctldisp/pkg version --fetch-retries=0 --fetch-timeout=10000 --cache "$NPM_CACHE"
```

Receipt result: `1.0.0`, exit 0; one upstream request through the registered server origin and Proxy Stream. Flags after `--` belong to npm. This is a read example, not authorization to publish. Do not add `--json` to Hufu exec.

## 5. Read refs from an authorized Git repository

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider cli-git --upstream https://hufu-e2e.invalid/ -- git ls-remote https://hufu-e2e.invalid/acme/demo.git
```

Receipt result: exit 0 for the empty test repository; two upstream requests through the registered origin and Proxy Stream. The `.invalid` URL was rewritten to an isolated authorized fixture; it will not work on the public network. Do not add push permission to reproduce a read.

## Portable assembly proof

[commands.tsv](commands.tsv) encodes the five exact client command shapes above with placeholder argv tokens. It uses `|` as the delimiter, not shell code. From a directory outside the source checkout:

```sh
sh /path/to/copied-agent-skill/examples/help-check.sh /absolute/path/to/hufu
```

The included helper reads only the copied Skill version and command templates, substitutes clearly fake help-only values, prints each assembled argv, injects `--help`, and requires the expected command usage. It never executes trust/bind/exec operations and never reads source files. This proves the directory contains enough information to assemble the commands; it is not a substitute for the successful server-backed receipt or actual authorization.
