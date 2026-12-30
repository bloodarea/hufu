# C8 / C9 integration contract (M3-01)

This implementation is the server security boundary. It imports no store, credentials, proxy, identity, resource, authz, audit, provider or tunnel package. Production composition injects `AdminStore`, `PasswordVerifier` (normally `Argon2idVerifier`), `TOTPVerifier` (normally `EncryptedTOTPVerifier` + `TOTPDecryptor`), `SessionStore`, optional `PasskeyStore`, and `Clock`. Never serialize raw storage models or errors.

## Listener and browser transport

`NewServer(Config, handler)` defaults to `127.0.0.1:8443` and HTTPS Origin `https://127.0.0.1:8443`. It requires server certificates, forces TLS 1.3, exposes only `ServeTLS`, and has no plaintext listener. A remote bind requires explicit `AllowRemote`. An Admin listener must never be shared with the business tunnel listener.

Both cookies use `__Host-`, `Secure`, `Path=/`, no Domain, and `SameSite=Strict`; the session cookie additionally has `HttpOnly`. Browser JavaScript reads only `__Host-hufu_admin_csrf` and sends its value in `X-CSRF-Token`. HTTP cannot establish this session: browsers reject the Secure cookies over HTTP. This is intentional. Cookies carry independent random 256-bit values; the session store indexes the SHA-256 digest of the session value. Session lifetime is eight hours.

Passkey is optional. A nil WebAuthn config yields disabled status `NotConfigured`, and begin/finish return HTTP 501 `{"code":"passkey_not_enabled"}`. Enabling Passkey requires an explicitly configured **DNS Origin**, e.g. `https://localhost:8443`; keep the listener address `127.0.0.1:8443`. IP literal RP IDs are forbidden by WebAuthn. `NewPasskeys` with an IP Origin returns `ErrPasskeyRPID` plus a disabled adapter with status `RpIDInvalid`: surface the error to the administrator; never silently enable it. Authenticated `GET /api/v1/settings` returns `{"passkey":{"enabled":false,"reason":"RpIDInvalid"}}` for that adapter. Use a certificate valid for the selected DNS name. Configured ceremonies require user verification, expire after two minutes, bind to browser/CSRF cookies, consume once, and persist updated counters before session issuance. Enrollment remains a composition concern via `PasskeyStore`.

## C8 host interface

```go
type Host interface {
    Mode() string
    OpenDataDir(context.Context) error
    Notify(context.Context, string) error
    Minimize(context.Context) error
}
type DesktopBridge interface {
    OpenDataDir(context.Context) error
    Notify(context.Context, string) error
    Minimize(context.Context) error
}
func NewWebHost() Host
func NewDesktopHost(DesktopBridge) Host
func Preferences(Host) BootPrefs // {web, desktopBridge}
```

`webHost` uses browser behavior (OS-only actions are no-ops). `NewDesktopHost(nil)` and `Preferences(nil)` select web behavior without panic. A bridge delegates optional native actions; it never bypasses Admin API permissions. Web frontend detects optional `window.hufuDesktop`; native window startup belongs to the desktop-shell slice. Wails imports remain solely behind `windows && !nogui`; `!windows || nogui` is pure Go.

## C9 routing and middleware

`Routes()` returns an independent copy of the fixed whitelist. Handler keys are `METHOD + " " + pattern`, e.g. `PUT /api/v1/kill-switch`. `Security.Handler(map[string]http.Handler)` seals the authentication and settings handlers, installs session/CSRF/step-up middleware, and attaches business handlers only to whitelisted routes. Missing business handlers and unknown paths/methods return 404; malformed or missing security inputs reject with 401/403. Escaped/unclean paths are rejected. A handler map entry does not create a route.

All POST/PUT/PATCH/DELETE requests, including login and Passkey, require an exact configured Origin or exact scheme/host Origin extracted from Referer, **and** matching CSRF header/cookie. If both Origin and Referer are supplied, both must match. Forwarded headers never override RemoteAddr or configured Origin. Authenticated writes also compare the CSRF digest to their server-side session. GET responses are `no-store`.

| Method | Path | Permission |
| --- | --- | --- |
| GET | /api/v1/auth/csrf | public |
| POST | /api/v1/auth/login | public |
| POST | /api/v1/auth/passkey/begin | public |
| POST | /api/v1/auth/passkey/finish | public |
| GET | /api/v1/session | authenticated |
| POST | /api/v1/auth/logout | authenticated |
| POST | /api/v1/auth/step-up | authenticated |
| GET | /api/v1/overview | authenticated |
| GET | /api/v1/devices | authenticated |
| POST | /api/v1/devices/{id}/approve | authenticated |
| POST | /api/v1/devices/{id}/revoke | password-step-up |
| POST | /api/v1/devices/{id}/pause | authenticated |
| POST | /api/v1/devices/{id}/resume | authenticated |
| GET | /api/v1/credentials | authenticated |
| POST | /api/v1/credentials/{id}/retry-revoke | password-step-up |
| GET | /api/v1/providers | authenticated |
| GET | /api/v1/providers/{id}/resources | authenticated; exact resource suggestions only |
| GET | /api/v1/providers/{id}/registered-resources | authenticated; admin-declared names |
| POST | /api/v1/providers/{id}/registered-resources | password step-up; add exact names, no grants |
| DELETE | /api/v1/providers/{id}/registered-resources | password step-up; remove exact name, no grants changed |
| POST | /api/v1/providers | password-step-up |
| PUT | /api/v1/providers/{id}/credentials | password-step-up |
| POST | /api/v1/providers/{id}/rotate | password-step-up |
| DELETE | /api/v1/providers/{id} | password-step-up |
| GET | /api/v1/policies | authenticated |
| POST | /api/v1/policies | authenticated |
| PUT | /api/v1/policies/{id} | authenticated |
| DELETE | /api/v1/policies/{id} | authenticated |
| GET | /api/v1/audit | authenticated |
| GET | /api/v1/events | authenticated |
| GET | /api/v1/settings | authenticated |
| PUT | /api/v1/settings/auth | password-step-up |
| GET | /api/v1/settings/totp/setup | password-step-up; only when inactive |
| PUT | /api/v1/settings/totp | password-step-up and current authenticator code |
| POST | /api/v1/settings/kek/rotate | password-step-up, local desktop only |
| GET | /api/v1/kill-switch | authenticated |
| PUT | /api/v1/kill-switch | password-step-up |

Bootstrap: GET auth/csrf returns 204 + anonymous CSRF cookie. POST auth/login accepts JSON `{username,password,totp}`, always verifies the password; accounts requiring TOTP return `totp_required` only after a correct password without a code. All required proofs must pass before issuing 204 + rotated session and CSRF cookies. POST auth/step-up accepts `{password}`, verifies the current session account, records password verification only on success, and returns 204. High-risk grants expire at five minutes exactly; login itself does not grant step-up. POST auth/logout requires CSRF, removes server-side session and expires cookies. Step-up failures share login backoff. Errors use fixed JSON codes and never expose verifier/store error text. Built-in JSON bodies are bounded to 64 KiB.

GET session includes `stepUpRemainingMs` as a non-secret hint capped by both the five-minute confirmation deadline and session expiry. Reading it and making protected requests do not move either deadline. The authoritative middleware still protects every mutation; if the step-up gate expires before the request reaches it, it returns HTTP 403 with `X-Hufu-Password-Recheck: required` before entering the protected handler.

`AdminStore.SaveLockedUntil` persists account-wide lock time; implementations must never shorten an active lock except a successful zero reset. Login failures are counted by canonical RemoteAddr IP + account (default threshold 3, exponential delay 1s through 30m). Persisted account lock also survives restart and blocks IP rotation. A single Authenticator must be shared across routes. Memory session store is concurrency-safe and bounded; production multi-process deployment must provide shared state.

Business handlers must independently enforce read/write authority and persist audit records before reporting critical mutations successful. Device approval is **not** step-up, but its handler must persist an approval audit event. M3-05 owns durable audit integration; this package deliberately does not import audit/storage packages. Settings/auth credential updates should also invalidate existing sessions in the production adapter.

GET projections must use explicit safe structs. `ProviderView` masks Token, Secret, PAT, PrivateKey and Authorization with `json:"-"`; `AdminRecord` masks hashes/encrypted TOTP/passkeys; Session masks password verification and CSRF digest. Never return an arbitrary upstream/storage object. C9 SSE format: `event: audit`, `id: <AuditEvent.ID>`, `data: <JSON AuditEvent{id,time,kind,outcome,correlation_id?}>`; resume uses `Last-Event-ID`. The audit event source and streaming lifecycle are injected by the later audit integration slice; the payload carries no arbitrary metadata or credentials. `correlation_id` was added by the C9 v1.2 revision as an optional, always server-generated request identifier so the console can join a live event with its ledger row; it is omitted when empty, and clients must never be able to supply or override it. The same identifier is also exposed by `GET /api/v1/audit` on each row, alongside `resource`, `reason`, `latency_ms`, `bytes_in` and `bytes_out`.
