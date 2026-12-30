# Changelog

Product versions follow [Semantic Versioning 2.0.0](SEMANTIC.md).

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
