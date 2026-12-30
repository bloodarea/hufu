// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；App 私钥只留服务端，
// 短票限定单仓库、最小权限并登记撤销句柄；错误/日志禁止含私钥、JWT 或 Token。

// Package githubapp implements server-side GitHub App RS256 JWT signing,
// single-repository installation token requests, and official active revocation.
// It deliberately does not implement persistence, encryption, audit, transport,
// a credential helper, or a revocation worker.
//
// # TTL policy and integration obligation
//
// Positive requested TTLs exceeding maxTTL or one hour are rejected BEFORE HTTP;
// negative TTLs and nonpositive policy limits are invalid. TTL=0 selects
// min(maxTTL, one hour). Shorter TTLs are supported as a LOCAL governance window.
// GitHub's installation-token endpoint has no configurable TTL parameter and
// normally returns a token expiring one hour after creation. We send only the
// supported repository_ids and permissions fields, never a fictitious expires_at.
//
// InstallationToken.ExpiresAt is the actual upstream expiration, never shortened
// to simulate upstream enforcement. LocalEnforcementWindow is the earlier of
// request-start + effective TTL and upstream expiry. Before releasing Token to a
// helper, the lifecycle layer must encrypt/persist it in active_credentials,
// schedule DELETE /installation/token by that local deadline, and retry failures
// from revoke_pending, including after a restart. A local deadline alone CANNOT
// prevent use directly against GitHub: until successful revocation or upstream
// expiry, the token remains usable. This adapter alone therefore cannot promise
// a strict sub-hour upstream lifetime. Integration must enforce this obligation.
//
// # Errors and cleanup
//
// Revocation returns one of three RevokeResult values and safe metadata in
// APIError. No raw upstream response or transport error is retained or wrapped.
// Invalid issuance responses containing a usable token trigger a bounded cleanup
// attempt. If that cleanup fails, TokenResponseError.PendingRevocationToken()
// yields the sensitive handle solely for encrypted persistence/retry; never log
// it or release it to a helper. This error's Error/GoString/JSON output is safe.
// No operation automatically retries token creation (which is not idempotent).
//
// # Configuration and secret handling
//
// NewClient takes a trusted server-registered API origin, never helper-controlled
// input. It refuses cleartext nonloopback origins and all HTTP redirects. HTTP
// loopback is permitted solely for offline httptest tests. Injected transports
// must not log headers, bodies, or credentials. The package itself emits no logs.
// Token is excluded from incidental JSON and fmt output; helper output must use
// the explicit Token field after the lifecycle persistence gate succeeds.
//
// Reference: GitHub REST Apps API, API version 2026-03-10; GitHub Apps JWT guide.
// https://docs.github.com/en/rest/apps/apps?apiVersion=2026-03-10
// https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app
package githubapp
