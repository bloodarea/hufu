# JSON output — v0.1.0

The real --json flags exist on connect, bind, trust add, status, serve, and lease issue; lease issue writes JSON to the designated private file, not stdout. No JSON error envelope is promised: errors are stderr and nonzero exit. Never log raw credentials or capability-bearing URLs, even when a command succeeds.

| Command | Success fields |
| --- | --- |
| trust add --json | trusted (boolean); local pin only |
| bind --json | code (8 digit string, preserve leading zeros), status (pending), instruction (human guidance) |
| connect --json | server (tunnel endpoint), spki_pin (verified pin), code, status (pending), instruction |
| status --json | server (optional), trusted (bool), connection, identity, fingerprint (optional device SPKI), secure_store, bind_flow, trusted_pins map |
| serve --json | provider, driver, endpoint, credential_file; optional registry, token_url, npm_config, cargo_config, docker_config |

Connect/bind code and instruction can contain the same ephemeral approval code. Pass only to authorized operator, redact from persistent logs. Connect's pin is validated during handshake; no policy is implied.

Status connection: not_connected, connected, unavailable. An unavailable probe may exit 0. Identity: present, not_enrolled, secure_store_unavailable, unavailable. secure_store is OS keyring (no plaintext fallback) or encrypted file (explicit opt-in); bind_flow is device_flow. trusted_pins is keyed by endpoint, each containing primary plus optional rotation array. A trusted pin alone is not an authenticated session. Require explicit connected, trusted, present for the intended endpoint before managed execution; resource authorization is checked independently.

Serve prints one report then remains running. endpoint/registry/token_url are loopback addresses; credential_file and config files are process-scoped sensitive handles, NOT permission to read the secrets. Use reported paths only for the designated native tool. Never echo config contents. Stop after use.

Lease issue writes an owner-only JSON receipt at --out: credential_id, engine, optional username/password/token, expires_at (Unix seconds), revocable, optional note. **Never parse secret fields into Agent context.** Prefer lease exec to avoid the file. Stdout is human metadata (path, expiry, ID); revoke takes the ID and prints revoked on success. lease exec does not provide JSON and streams child output, which must be safely handled.

exec, model download, lease revoke/exec, completion, help and parent commands do not have wrapper JSON. The child may support its own flags after --. git-helper is Git protocol and contains a short token; never manually capture it.
