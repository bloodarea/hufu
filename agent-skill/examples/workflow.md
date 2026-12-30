# Operational workflow (Agent can follow without source checkout)

Read [safety](../safety.md) first. Use the same installed binary, client directory, tunnel and identity backend in every command. Below are POSIX shell examples; Git Bash works on Windows. In PowerShell the equivalent first-time and read flow is included. Uppercase identifiers are operator-supplied variables, not literal text. Do not print the values of access codes, secrets, temporary configs or capability-bearing URLs. No dependence on original receipts or source files.

## 1. Existing device or first enrollment

The operator supplies CLIENT_DIR and TUNNEL, plus the real provider, precise resource and required action. Find executable and version; no need to enroll again if already connected.

```sh
hufu --version
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" status --json
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" status --connect --json
```

Continue only with v0.1.0, matching server, trusted=true, identity=present and connection=connected. If not enrolled, operator copies access code from their local Hufu console over an independently trusted channel. Pass it directly to the CLI once (do not record in script or transcript).

```sh
hufu --data-dir "$CLIENT_DIR" connect "$ACCESS_CODE" --json
```

Read server, spki_pin, code, status=pending, instruction. Use result.server as TUNNEL in subsequent calls. If HUFU_SERVER conflicts with access code, stop and resolve with operator. An alternative for an operator-supplied independently verified tunnel endpoint and pin is:

```sh
hufu --data-dir "$CLIENT_DIR" trust add --server "$TUNNEL" --pin "$TUNNEL_PIN" --json
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" bind --json
```

Present the eight-digit code only to the authorized administrator, who approves in Hufu and grants the exact provider/resource/action policy. Do not approve yourself. After confirmation probe status again. When the device is inactive, the server is untrusted or policy denied, STOP; do not use direct commands, new credentials, identities, alternate provider or public-direct.

PowerShell equivalents (the variables must already contain operator-confirmed values; if the binary is not on PATH use `& $Hufu` with a verified absolute path):

```powershell
hufu --version
hufu --data-dir "$ClientDir" --server "$Tunnel" status --json
hufu --data-dir "$ClientDir" connect "$AccessCode" --json
# After administrator approval and exact policy grant:
hufu --data-dir "$ClientDir" --server "$Tunnel" status --connect --json
hufu --data-dir "$ClientDir" --server "$Tunnel" exec --provider "$GitProvider" --upstream "$GitBase" -- git ls-remote "$RepoUrl"
```

## 2. Read paths (existing matching grants)

Use only the real registered provider IDs, repo and scope/package. Verify no project overrides/alternate credential helpers or direct URLs. Do not run all examples indiscriminately; choose the one appropriate to the requested task.

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$NPM_PROVIDER" --scope "$NPM_SCOPE" -- npm view "$PACKAGE" version --fetch-retries=0 --cache "$NPM_CACHE"
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$NPM_PROVIDER" --scope "$NPM_SCOPE" -- npm install "$PACKAGE" --ignore-scripts
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$GIT_PROVIDER" --upstream "$GIT_BASE" -- git ls-remote "$REPO_URL"
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$GIT_PROVIDER" --upstream "$GIT_BASE" -- git clone "$REPO_URL"
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$PYPI_PROVIDER" -- pip download --no-deps --no-cache-dir --dest "$WHEEL_DIR" "$PYPI_PACKAGE"
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$CARGO_PROVIDER" -- cargo fetch --locked
```

For Git, use exact matching HTTPS URL; verify fetch/push URLs separately, no SSH or unexpected submodule access. Cargo fetch runs in a project with an approved manifest/lockfile. For package operations, use a verified workspace without project/env settings that override Hufu (extra index, alternative registry, direct URL, etc.). Do not run untrusted lifecycle scripts. Use an isolated non-secret cache for audit; local cache is not evidence of a fresh authorized read. Native child exit 0 plus a matching server audit event proves the intended route was used; wrapper itself cannot guarantee all native traffic. Ask the operator to verify the audit if required. A denial/other route stops dependent work.

## 3. Writes — only when requested AND granted

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$GIT_PROVIDER" --upstream "$GIT_BASE" --allow-push -- git push "$REPO_URL" "$REFSPEC"
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$NPM_PROVIDER" --scope "$NPM_SCOPE" --allow-publish -- npm publish
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$PYPI_PROVIDER" --allow-publish -- twine upload "$WHEEL"
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" exec --provider "$CARGO_PROVIDER" --allow-publish -- cargo publish
```

Before publish confirm correct package, version, artifact, and grant. Never add write flags to read examples or retry an uncertain mutation. GitHub App short-ticket alternative only via preconfigured, operator-verified Git helper for this repository (see commands.md), never by manual get or independent credentials.

## 4. Managed models, OCI, and temporary leases

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" model download --provider "$MODEL_PROVIDER" --driver huggingface --repo "$MODEL_REPO" --revision "$REVISION" --file "$MODEL_FILE" --out "$NEW_OUTPUT" --size "$BYTES" --sha256 "$DIGEST"
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" lease exec --provider "$LEASE_PROVIDER" -- psql -h "$DB_HOST" -d "$DB_NAME"
```

For ModelScope use driver modelscope; size/digest optional, independently verified recommended. Never add --public-direct. For lease exec select the trusted, operator-approved program and target, not a shell or env dump. On revoke failure report and ask the operator to check active credentials; no new lease as workaround. If file-based lease is explicitly required, use issue with a new private path, pass it directly to consumer without showing content, then revoke via ID and remove just that file. See commands.md for exact syntax.

OCI: start the managed bridge in an isolated supervised terminal (it must stay alive), only for authorized provider:

```sh
hufu --data-dir "$CLIENT_DIR" --server "$TUNNEL" serve --provider "$OCI_PROVIDER" --driver oci --json
```

Read just the report fields registry and docker_config. Validate registry is http://127.0.0.1:PORT. Strip only http:// for the image name; use reported docker_config path with the same machine's approved Docker client/daemon:

```sh
docker --config "$BRIDGE_CONFIG" pull "$LOOPBACK_HOST_PORT/$OCI_REPO@$OCI_DIGEST"
```

Verify digest and corresponding Hufu audit; don't alter global config or Docker daemon trust, don't fall back to Docker Hub directly. If Docker environment cannot use the authorized loopback bridge, stop and request approved local integration (e.g. a native OCI client) rather than making the bridge reachable on the network. Stop the exact bridge with normal interrupt and confirm temporary config removed. For Maven/NuGet/Gems/Composer/Hex use approved project configuration that consumes the environment variable in commands.md, otherwise stop; bare exec will not automatically route them.

## 5. Diagnose without bypass

| Observation | Next action |
| --- | --- |
| trusted false, pin mismatch, secure store unavailable | Stop; independently verify endpoint/pin or obtain approved encrypted identity configuration. Never overwrite keys or weaken TLS. |
| pending code, connection unavailable, UNAUTHENTICATED | Stop; authorized operator confirms approval/active device and correct endpoint. |
| 403 / NO_MATCHING_POLICY, provider inactive | Stop; ask operator for exact provider/resource/action grant or repair. No direct access, alternative token, mirror, cache or public-direct. |
| 503 global kill switch | Stop; only authorized operator may restore service. |
| 502 or transient I/O | Distinguish upstream failure; bounded retry of a read via the same route only. No automatic retry of writes. |
| route cannot be verified or unknown native config | Stop; request correct managed integration, not guess. |
| child exit 0, but audit unavailable or cache-only result | Do not report real network authorization proof; report what was observed. |

Return redacted operation/result, status, explicit missing grant or route, and cleanup outcome. All external operations are performed within Hufu authorization or the explicitly granted helper/lease delegation.

The portable help-only check `sh examples/help-check.sh /absolute/path/to/hufu` uses dummy placeholders and does not execute real operations. See [verification](../evidence/verification.md).
