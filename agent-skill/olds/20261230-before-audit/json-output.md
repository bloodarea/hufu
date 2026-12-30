# JSON output — v0.1.0

Help confirms where `--json` exists, but help does **not** describe field schemas. The field declarations here come from the CLI serializers, checked against the supplied successful CLI receipt and fresh local output as identified below. These are success-output schemas, not a promise of JSON errors. CLI errors go to stderr as `hufu: ...` with nonzero exit; do not assume a JSON error envelope.

## trust add --json

Measured successful receipt and fresh isolated run: `{"trusted":true}`.

| Field | Type | Meaning |
| --- | --- | --- |
| `trusted` | boolean | The verified pin was recorded successfully. Does not mean a connection or approval occurred. |

## bind --json

Measured successful receipt: fields `code`, `status`, `instruction`.

| Field | Type | Meaning |
| --- | --- | --- |
| `code` | string | 8 decimal digits, including possible leading zeroes. Ephemeral approval code; do not log or persist. |
| `status` | string | `pending`; not `active` and not resource authorization. |
| `instruction` | string | Human guidance to the server operator; not a machine-stable command parser. |

This task does not repeat enrollment against a live server. The successful bind result was observed in the supplied real-binary receipt. The implementation was read to confirm the same exact fields. No challenge, signature, private key, upstream PAT, or `local_cap` is in this output.

## status --json

Measured successful connected receipt, serializer inspection, and a fresh non-connecting local run:

| Field | Type | Presence / meaning |
| --- | --- | --- |
| `server` | string | Omitted when the endpoint is empty. |
| `trusted` | boolean | A pin set for the selected endpoint exists locally. |
| `connection` | string | `not_connected` without probing; `connected` for a successful Ping; `unavailable` on failed connection or Ping. |
| `identity` | string | `present`, `not_enrolled`, `secure_store_unavailable`, or fallback `unavailable`. |
| `fingerprint` | string | Device SPKI `sha256:<hex>`; omitted when no loaded identity. Not the server pin. |
| `secure_store` | string | Current implementation: `OS keyring (no plaintext fallback)`. |
| `bind_flow` | string | Current implementation: `device_flow`. |
| `trusted_pins` | object | Endpoint-keyed map; empty object when no pin is found. |
| `trusted_pins[endpoint].primary` | string | Primary server SPKI fingerprint. |
| `trusted_pins[endpoint].rotation` | array of strings | Optional transition pins; omitted when empty. Source-confirmed; not present in the supplied single-pin receipt. |

Do not depend on object-key ordering or formatted indentation. A probe failure is reported in `connection`; the command can still exit 0. An empty or missing identity must not trigger a plaintext key fallback.

## Commands without wrapper JSON

`exec` forwards child stdout/stderr and exit status. A child tool's own machine-output flag, if used, is that tool's contract, not a Hufu flag. `git-helper` stdout is Git credential protocol and may contain a short-lived secret: never redirect it to a JSON parser, file, transcript, or log. `completion`, `help`, and parent `trust` have no `--json` flag.
