// 注意事项：仅短期 installation token 可以经已认证 Control Stream 返回 helper；
// App 私钥、JWT、KEK 及上游长效凭据绝不能下发或进入日志。
//
// Package githelper implements Git's credential-helper protocol, C4
// IssueShortToken RPC, encrypted active_credentials persistence and GitHub App
// revocation. Run store/erase are unconditional no-ops, including no stdin reads.
// Git pack data goes directly to the registered upstream; this package never
// opens a Proxy Stream and never forwards Git HTTP traffic through hufud.
//
// Integration: construct SQLStore with the migrated SQLite database, launch
// Worker.Run before enabling issuance, configure mandatory GrantAuthorizer and
// ProviderSource, then route IssueShortToken to Issuer.Handle or ServeControl.
// The authenticated device ID is supplied by the server connection, never RPC
// payload. Authorizers must independently map host/path to an exact registered
// repository and explicit read/write policy; missing grants fail closed.
//
// SQL expires_at is the conservative LocalEnforcementWindow, NOT a fabricated
// GitHub expiration. The authentic upstream expiry is retained in the encrypted
// handle. Worker revokes when this local deadline arrives even if the upstream
// token is still valid. Run immediately scans durable rows after startup, then
// polls and responds to Wake; Wake structurally implements credentials.Revoker
// without importing that package. One active Worker per database is required.
//
// Persistence precedes every successful response. Failed persistence triggers
// independent best-effort upstream cleanup and a durable pending-record retry.
// ErrCleanupPending means both cleanup and durable recovery failed: issuance
// stays denied and the host must surface this operational failure. No token is
// returned on this path. A crash between an upstream mint and its durable local
// commit is inherently non-atomic; GitHub's authentic expiry bounds that window.
package githelper
