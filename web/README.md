# Hufu shared console

The existing Magpie-style five-view shell is shared by the browser and Windows host. `Assets embed.FS` and `FS()` expose the same complete bundle. The browser loads native ESM modules; no frontend build or package install is required.

- `assets/layout.js`: optional `bootPrefs` / `hufuDesktop` bridge, persistent sidebar, system/light/dark theme and accessibility preferences. CSS switches to the bottom tab bar at 760px.
- `assets/api.js`: C9 v1.1 same-origin transport, CSRF bootstrap/double submit, safe JSON response guard and friendly 404/501 handling.
- `assets/app.js`: hash routing, five views, independent read/write ACL controls, write-only credential forms, password recheck, native EventSource reconnect and safe audit export.

Upstream credentials only enter password inputs for writes; inputs are cleared before dispatch, request objects are cleared after completion, and responses are checked before state/render/export. Successful providers writes should return 204 or a safe status projection. No reveal/copy/export route for upstream credentials exists. Audit export uses a fixed field allowlist and protects CSV cells against formula execution.

The first local visit opens an isolated setup session if, and only if, it creates the first administrator. The initial login key and authenticator setup code are available on explicit reveal from that original local session for 15 minutes. The regular password re-verification requirement still applies when replacing the administrator login key. Device access codes remain a separate CLI enrollment workflow. The console hides its navigation and dashboard until the session check succeeds, and treats a signed-out visit separately from a lost connection.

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

## Real Web onboarding and screenshot acceptance

Build a native headless server, then set `HUFU_WEB_BINARY` to that binary and
optionally set `HUFU_CHROMIUM` to a Chromium executable (otherwise the Playwright
default is used). Run `python3 scripts/e2e/hufu-web-onboarding.py` in an environment
with Playwright installed. `HUFU_SCREENSHOTS` sets the output directory. The run
opens a real loopback service with fresh data and deliberately generated test
credentials, exercises first launch, generated credentials, sign-out/sign-in,
and credential change, and captures the main pages and tabs without secrets.
It does not exercise WebView2 or live upstream platforms.
