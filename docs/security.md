# v0.1 安全模型与运维要求

Hufu 把上游长效凭据保留在服务端。npm 与 genericgit 通过受控流式代理访问上游；GitHub App 按授权申请单仓库短期票据，由客户端直连上游。短票不同于上游长效 PAT 或 App 私钥，仍是敏感凭据，不得记录或持久化。

## 两套服务端指纹与设备身份

- **Admin HTTPS**：默认仅监听 `127.0.0.1:8443`，使用独立、持久化的 ECDSA P-256 自签证书与 TLS 1.3。它的 SPKI 为 `admin_spki`；启动日志的兼容字段 `SPKI` 也指 Admin 证书。
- **业务隧道**：TLS 1.3、mTLS、ALPN `hufu/1`，通过 yamux 分离 Control（`0x01`）与 Proxy（`0x02`）流。它使用独立身份，对外指纹为 `tunnel_spki`。
- **客户端设备**：每台设备有自己的 Ed25519 身份及持有证明，设备指纹也不能代替服务端 Pin。

**Admin SPKI 与 tunnel SPKI 是两个不同指纹，不可互换。** `hufu trust add --server <隧道host:port> --pin sha256:<hex>` 必须固定可信带外核对的 `tunnel_spki`。未固定信任时拒绝连接，无静默 TOFU；可重复 `--pin` 配置经过核验的过渡 Pin。`--spki-pin-only` 是显式的主机名匹配例外，不是免除 Pin 校验。

Admin 自签证书需要独立核验，业务隧道 Pin 不会替浏览器信任 Admin 证书。不要把关闭证书检查当作日常运维配置。

## 设备存储、绑定与撤销

设备身份优先使用 OS keyring：Windows Credential Manager、macOS Keychain 或 Linux Secret Service。存储不可用会明确报错，禁止静默回退明文。身份存储层的加密文件方式需要用户显式选择和确认，以 Argon2id 派生密钥并用 AES-GCM 加密，文件权限为 0600；Windows 环境同时应配置相应的文件 ACL。不要把身份文件或系统凭据存储导出到仓库或其它设备。

Device Flow 使用随机挑战与 Ed25519 签名证明持有私钥。8 位短码默认 300 秒过期，只保存带服务端 pepper 的 HMAC-SHA256，不保存短码明文。按来源 IP 与设备指纹限流，消费、拒绝或过期后不能重放。未登记设备仅能执行绑定，不能通过业务代理访问资源。

审批与授权独立：active 状态不会自动获得任何策略。暂停/撤销取消该设备活跃会话、拒绝新访问；revoked 是终态。GitHub App 等可撤销短票进入主动回收流程，失败保留 revoke_pending、按退避重试，服务重启后继续巡检。上游故障时回收完成时间取决于上游可用性，不应把本地断流等同于上游短票已撤销成功。

## 凭据静态加密与 KEK

Provider 凭据逐行使用 AES-256-GCM 信封加密：每条记录随机独立 256 位 DEK，DEK 再由版本化 KEK 包裹。数据与包裹操作使用独立随机 12 字节 nonce。

结构化 AAD 绑定表、记录、Provider/设备、用途及 KEK 版本：

```text
hufu/v1|<table>|<record_id>|<provider_or_device_id>|<purpose>|kek_v<N>
```

AAD 域隔离使跨行、跨用途替换不能通过认证。加密组件支持 KEK 版本轮换时重包 DEK；这并非自动向上游申请或轮换 PAT 的承诺。Admin TOTP 使用其独立的 KEK/AAD 加密格式，预置要求见 [快速上手](quickstart.md)。

服务端 KEK 来源包括原始 32 字节文件、TTY 口令经 Argon2id 派生及仅供开发/CI 的 Base64 环境变量 `HUFU_KEK`。启用环境变量来源时会打印固定安全警告，不打印值。生产优先使用受保护文件或 TTY 来源；保存数据库与相应 KEK 版本的安全备份，禁止把 KEK 与数据库一起公开分发。不要只修改 `HUFU_KEK_VERSION` 或覆盖 KEK 文件就期望旧数据自动可读。

仓库根的 `.env.example` 只保存示例值，复制为 `.env` 后该文件已被忽略；密钥文件、SQLite 数据库及其 WAL、轮换备份和证书同样不入库。本地数据目录属于密钥材料，不要随源码一起分发或放进发布产物。

## 默认拒绝与出口约束

服务端每次请求重新评估：全局熔断、设备实时状态与有效期、Provider 状态、服务端解析的资源/操作以及显式启用策略。客户端提供的 action 提示不能扩大权限；npm install 不隐含 publish，Git pull 不隐含 push。

代理目标仅由已注册 Provider 的固定 Origin 与规范化路径构成。出站解析后检查 IP，并直接拨号到已检查的 IP，防止二次解析绕过。默认拦截回环、私网、链路本地及多播；私网访问需要 Provider 显式配置许可。跨域重定向不自动携带凭据；响应剥离 Set-Cookie 与 WWW-Authenticate。

正文通过固定 32 KiB 缓冲流式传输，配合超时和并发上限。客户端回环桥接仅绑定 `127.0.0.1:0`，使用高熵、常量时间校验的生命周期能力令牌。临时 npm/Git 配置不含上游长效凭据，进程退出后清理。

## 管理面、审计与应急

Admin 登录始终验证 Argon2id 密码；启用二步验证后，还会在后端强制验证 TOTP。升级不改变原有启用状态。写入需要同源检查及 CSRF 校验，高危操作还要求最近五分钟内密码复核。Cookie 使用 `__Host-` 前缀及 Secure、HttpOnly、SameSite=Strict。GET 只返回公开元数据，不返回密钥字段；凭据输入保存后清空。

审计统一脱敏，数据库 append-only 触发器禁止修改和删除历史。高权限变更与审计同事务提交，审计失败则业务写失败。SSE 对外仅发送 `id/time/kind/outcome`，无凭据明文。

全局熔断保存为 `meta_config.global_kill_switch`，触发后取消活跃受管会话并阻断新业务授权，管理面与凭据回收继续运行。发生凭据泄漏时，除本地熔断/设备撤销外，还应由上游管理员撤销受影响的长效凭据，并通过控制台替换托管值；不要依赖客户端删除本地配置来完成服务端回收。
