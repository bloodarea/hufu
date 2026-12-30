# Changelog

Product versions follow [Semantic Versioning 2.0.0](SEMANTIC.md).

## [0.2.0] - 2026-12-30

### 中文

这是首个公开版本之后的首次安全加固与稳定性更新：收紧桌面自动登录和首个管理员创建边界，修复代理、撤销与关闭流程中的边界问题，并改进管理台大数据量列表与审计导出的可靠性。

#### 体验优化

- 管理台「设备」「平台」「策略」「临时凭据」列表新增服务端分页与筛选参数（`limit`、`offset`、`q`、`id`、`device_id`、`provider_id`），响应增加 `total`、`limit`、`offset`、`next_offset`；控制台会自动读取完整集合，不带分页参数的旧请求仍返回原结构。
- 访问记录增加 `actor_type`、`device_id`、`provider_id` 字段；控制台筛选、实时刷新和导出基于同一份已确认的查询快照，修改筛选条件后导出按钮会禁用，避免下载旧结果。
- 更新检查会分页读取发布列表（最多 10 页、每页 30 条）以找到当前通道的最新版本；超过上限时明确报错，不再把不完整结果当作最新版。

#### 问题修复

- Windows 桌面版自动登录改由原生宿主签发的一次性凭据授权，`/api/v1/auth/desktop-session` 拒绝普通网络调用方；桌面控制台打开后仍会自动登录，网络管理台仍需管理员登录凭据。
- 管理台实时事件流（SSE）在会话撤销或过期后立即结束；停止运行时会排空管理请求、隧道和后台任务后再关闭数据库，调用方超时只强制关闭传输，不会提前释放数据库锁。
- Git 代理只跟随同源且仍匹配已授权资源与操作的重定向，并隐藏上游 `Location`；写方法不跟随重定向。Cargo 上传改为流式写入权限受限的临时文件，Cargo/PyPI 受管上传增加读取超时保护。
- 数据库备份与恢复改为流式写入权限受限的暂存文件；恢复前校验 SQLite 完整性、受支持的 schema 版本、必需的表列/索引/触发器与外键约束。
- 设备会话与撤销联动：暂停或撤销后关闭活跃隧道流；Vault 租约在持久化时于同一事务内重新校验权限，被拒绝的租约独立清理并在失败时保留可重试状态。
- 控制台在「状态已提交但回收待处理」时不再误报失败；各列表、凭据和审计加载失败时会清除旧数据并提示；桌面更新与 KEK 轮换期间不再复用正在停止的运行时。

#### 其他变更

- 修正安装文档与部署注释中已过期的一次性引导码说明：首个管理员改为由本机回环访问控制台自动创建，或使用 `hufud admin init --username admin` 预创建。
- Agent Skill 同步至 v0.2.0，验证说明位于 `examples/verification.md`。

#### 重要说明

- 不兼容的管理 API 变化：`POST /api/v1/auth/bootstrap` 已移除，依赖一次性引导码建号的脚本需要改用本机回环自动建号或 `hufud admin init --username admin`。
- 产品版本升级到 0.2.0；数据库 schema 版本（5）与启动器契约版本（1.0.0）保持不变，0.1.0 安装可按原流程升级。
- Windows x64 构建与自动化回归在本机 Windows 上执行；Linux 与 macOS 包仍仅交叉编译，未做实机运行验证。Windows 桌面版需要 Microsoft Edge WebView2 Runtime。

### English

Hufu 0.2.0 is the first security-hardening and stability update after the initial public release. It tightens desktop auto-login and first-administrator creation, fixes boundary issues in proxying, revocation, and shutdown, and improves large management lists and audit export in the console.

#### Improvements

- The Devices, Providers, Policies, and Credentials lists now support bounded server-side paging and filtering (`limit`, `offset`, `q`, `id`, `device_id`, `provider_id`) and return `total`, `limit`, `offset`, and `next_offset`; the console loads complete collections across pages, while requests without paging parameters keep the previous response shape.
- Audit events now include `actor_type`, `device_id`, and `provider_id`. Console filtering, live refresh, and export rely on one confirmed query snapshot; export buttons are disabled when filter inputs change so stale results cannot be downloaded.
- Update checks page through the release feed (up to 10 pages of 30 entries) to find the newest release for the current channel, and fail explicitly when the bound is exceeded instead of reporting an incomplete search as the latest release.

#### Bug Fixes

- Windows desktop auto-login is now authorized by a single-use capability grant minted by the native host; `/api/v1/auth/desktop-session` rejects ordinary network callers. Opening the desktop console still signs in automatically, while the web console still requires the administrator login credential.
- The console event stream (SSE) ends when its session is revoked or expires. Shutdown now waits for management requests, tunnels, and workers to settle before closing the database; a caller timeout only forces transports closed and cannot release the database lock early.
- The Git proxy follows only same-origin redirects that still match the authorized resource and action, and hides the upstream `Location` header; write methods are not redirected. Cargo uploads stream into a private temporary file, and managed Cargo/PyPI uploads gain read-timeout protection.
- Database backup and restore stream into owner-only staging files; restore validates SQLite integrity, a supported schema version, required tables, columns, indexes, and triggers, and foreign keys before publication.
- Device sessions are tied to revocation: pausing or revoking a device closes its active tunnel streams. Vault leases re-evaluate authority in the same transaction that persists the lease; rejected leases are cleaned up independently and retain a retryable state when cleanup fails.
- The console no longer reports failure when state is committed but revocation is still pending, clears stale data and reports load failures for lists, credentials, and audit, and avoids reusing a stopping runtime during desktop updates or KEK rotation.

#### Other Changes

- Expired one-time-code instructions were corrected in the installation guide and deployment comments: the first administrator is created automatically when the console is opened from a genuine loopback client, or pre-created with `hufud admin init --username admin`.
- The Agent Skill is updated to v0.2.0, with its verification notes under `examples/verification.md`.

#### Important Notes

- Incompatible management API change: `POST /api/v1/auth/bootstrap` has been removed. Scripts that exchanged a one-time bootstrap code must switch to loopback first-run creation or `hufud admin init --username admin`.
- The product version is now 0.2.0. The database schema version (5) and launcher contract version (1.0.0) are unchanged, and 0.1.0 installations can upgrade through their normal routine.
- Windows x64 builds and automated regressions ran on a real Windows host; Linux and macOS packages are still cross-compiled only and have no runtime verification on those platforms. The Windows desktop requires Microsoft Edge WebView2 Runtime.

## [0.1.0] - 2026-12-30

### 中文

首个公开版本：一个自托管凭据网关，上游长效凭据留在服务端，经管理员审批的设备按明确的资源与操作策略访问受管软件包与 Git 仓库；提供 Windows 桌面版、无头服务端、`hufu` CLI、管理控制台与可分发的 Agent Skill。

#### 新增功能

- 设备身份与接入：Ed25519 设备身份保存在操作系统钥匙串（或显式选择的加密文件）；`hufu connect` 带外接入码、8 位限时 Device Flow 短码与管理员人工审批。安全存储不可用时明确报错，不回退明文文件。
- 默认拒绝授权：设备审批与资源授权分离，按设备、资源和操作分别授予读取、写入、发布与凭据操作；暂停或撤销设备立即使其活跃会话与已签发凭据失效。
- 受管上游平台：npm registry scope、PyPI、Cargo、Hugging Face、ModelScope、Docker Hub / GHCR 与其他 OCI 镜像仓库、通用 Git 服务、Git OAuth、GitHub App 单仓库短期票据，以及 Vault / OpenBao 动态凭据（数据库、云 STS、SSH OTP）。
- 安全传输与存储：TLS 1.3 Admin HTTPS、mTLS 隧道（ALPN `hufu/1`，yamux Control/Proxy 双流）、带外 SPKI 固定、Provider 凭据逐行 AES-256-GCM DEK/KEK 信封加密。
- 管理控制台：首页、设备、平台、访问记录、设置五个视图；CSRF 与 Origin 校验；敏感操作要求管理员登录密钥复核；可选 TOTP 二步验证；凭据只写不回显；append-only 审计与 SSE 实时事件；设备撤销与全局紧急熔断。
- CLI 与 Agent Skill：`trust add`、`connect`、`bind`、`exec`、`git-helper`、`status`，以及可分发的 Agent Skill 与机器可校验的命令合约。
- 运维与更新：跨进程锁下的在线数据库备份、恢复与 KEK 轮换；Windows 桌面版分阶段更新、独立更新助手、受管文件回滚与中断事务恢复。

#### 重要说明

- Windows x64 桌面版与无头版在真实 Windows 机器上验证；Linux、macOS 版本仅经过交叉编译，不代表各平台实机验证。
- Windows 桌面版需要 Microsoft Edge WebView2 Runtime；Linux 与 macOS 只运行无头服务端。
- 当前处于 `0.x` 初始开发阶段，公共 API 可能后续调整。

### English

First public release: a self-hosted credential gateway that keeps upstream credentials on the server and lets administrator-approved devices access managed packages and Git repositories only through explicit resource and action policies. It ships a Windows desktop app, a headless server, the `hufu` CLI, an admin console, and a distributable Agent Skill.

#### New Features

- Device identity and enrollment: Ed25519 device identities in the OS keyring (or an explicitly chosen encrypted file); out-of-band access codes for `hufu connect`, expiring 8-digit Device Flow codes, and manual administrator approval. Unavailable secure storage is reported as an error and never silently replaced by plaintext.
- Default-deny authorization: device approval is separate from resource grants; read, write, publish, and credential operations are granted independently per device, resource, and action. Suspending or revoking a device invalidates its active sessions and issued credentials.
- Managed upstream platforms: npm registry scopes, PyPI, Cargo, Hugging Face, ModelScope, Docker Hub / GHCR and other OCI registries, generic Git services, Git OAuth, GitHub App short-lived repository tickets, and Vault / OpenBao dynamic credentials (databases, cloud STS, SSH OTP).
- Protected transport and storage: TLS 1.3 Admin HTTPS, an mTLS tunnel with ALPN `hufu/1` and yamux Control/Proxy streams, out-of-band SPKI pinning, and per-record AES-256-GCM DEK/KEK envelope encryption for provider credentials.
- Admin console: five views (overview, devices, platforms, audit, settings), CSRF and Origin checks, administrator login-key re-confirmation for sensitive actions, optional TOTP two-step verification, write-only credential inputs, append-only audit with live SSE events, device revocation, and a global kill switch.
- CLI and Agent Skill: `trust add`, `connect`, `bind`, `exec`, `git-helper`, and `status`, plus a distributable Agent Skill and a machine-checkable CLI contract.
- Operations and updates: online SQLite backup, restore, and KEK rotation under a cross-process lock; staged Windows desktop updates with an independent updater, managed-file rollback, and interrupted-transaction recovery.

#### Important Notes

- Windows x64 desktop and headless builds were exercised on real Windows machines. Linux and macOS builds are cross-compiled only and do not claim runtime verification on those platforms.
- The Windows desktop requires Microsoft Edge WebView2 Runtime; Linux and macOS run the headless server only.
- This is a `0.x` initial-development release; public APIs may change in later versions.
