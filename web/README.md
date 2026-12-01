# Hufu shared console

The existing Magpie-style five-view shell is shared by the browser and Windows host. `Assets embed.FS` and `FS()` expose the same complete bundle. The browser loads native ESM modules; no frontend build or package install is required.

- `assets/layout.js`: optional `bootPrefs` / `hufuDesktop` bridge, persistent sidebar, system/light/dark theme and accessibility preferences. CSS switches to the bottom tab bar at 760px.
- `assets/api.js`: C9 v1.1 same-origin transport, CSRF bootstrap/double submit, safe JSON response guard and friendly 404/501 handling.
- `assets/app.js`: hash routing, five views, independent read/write ACL controls, write-only credential forms, password recheck, native EventSource reconnect and safe audit export.

Upstream credentials only enter password inputs for writes; inputs are cleared before dispatch, request objects are cleared after completion, and responses are checked before state/render/export. Successful providers writes should return 204 or a safe status projection. No reveal/copy/export route for upstream credentials exists. Audit export uses a fixed field allowlist and protects CSV cells against formula execution.

C9 currently defines no TOTP provisioning/rotation, Passkey enrollment/deletion, session-list endpoint or cross-session forced-logout endpoint. The Security panel displays safe statuses from settings, the current session, and an explicit unavailable message for unimplemented management operations. It does not invent API routes. Pause/resume and credential ledger/retry calls use the frozen v1.1 routes and show “该能力尚未启用” on 404/501.

## Reproducible checks

```sh
node --check web/assets/api.js
node --check web/assets/layout.js
node --check web/assets/app.js
node --test web/tests/*.test.mjs
go test -v ./web/...
go build ./web/...
go vet ./web/...
gofmt -l web
```

For browser inspection, opt into the test-only in-memory API and the exact embedded static bundle:

```sh
HUFU_WEB_PREVIEW=1 go test -run TestConsolePreviewServer -v -timeout 65m ./web
```

The test prints random HTTP and self-signed HTTPS URLs and stops after one hour (or terminate the test process). The HTTPS URL is required for `__Host-` Secure CSRF cookies and browser write tests. The generated certificate and fixture credentials are ephemeral. A test client must trust the test certificate for that isolated run. The fixture is compiled only into tests and never into hufud.

This verifies **embed.FS + a temporary random-port HTTP/TLS service**. It does **not** verify **hufud's real startup/static mount or production backend data handlers**; runtime integration is a separate slice. Evidence screenshots use explicitly synthetic fixture data and are stored under `docs/internal/`.
