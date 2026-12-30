# v0.1 管理控制台

控制台由 `hufud` 的独立 Admin HTTPS 服务提供，默认地址 `https://127.0.0.1:8443`。Web 模式与 Windows Wails v3 桌面壳使用同一套界面；Windows 桌面模式需要 WebView2 Runtime。初次启动的一次性建号与设备绑定见 [快速上手](quickstart.md)。

## 登录与证书

先核对管理台 HTTPS 证书及 `admin_spki`，再输入管理员登录密钥。新安装默认不启用二步验证；开启后，在密钥验证成功时再输入手机验证器生成的六位动态码。升级保留原有的二步验证设置。

**Admin SPKI 与 tunnel SPKI 是两个不同指纹。** 浏览器验证的是 Admin HTTPS 证书；CLI 的 `trust add` 固定的是业务隧道 `tunnel_spki`。总览中的业务 SPKI 应用于隧道端点，请勿将启动日志里的兼容 `SPKI` 字段（Admin）当成隧道 Pin。

登录失败有按 IP 与账号的退避锁定。会话使用 `__Host-` 前缀 Cookie，具备 Secure、HttpOnly、SameSite=Strict。写入操作同时校验精确匹配的 Origin/Referer 与 CSRF token；直接调用 API 时也不能省略这些校验。

添加平台、替换平台凭据等需要二次确认的操作，只在最后提交时判断是否需要登录密钥。成功确认后，同一个登录会话内可复用 **5 分钟**；点击保存不会延长这段时间，退出或重登也不会沿用它。确认只用于管理操作，不会赋予设备仓库访问权限。备份、恢复、切换密码登录、紧急暂停或恢复，以及轮换安全密钥等高影响操作，会在管理台单独要求再次确认。

## 五个视图

| 视图 | 已提供的操作与信息 |
| --- | --- |
| 总览 | 网关状态、隧道地址、SPKI、活跃设备、待审批请求、活跃凭据及当天 ALLOW/DENY 统计。 |
| 设备 | 待审批绑定请求、设备身份摘要、审批、暂停、恢复、撤销。 |
| Provider 与策略 | 创建已支持的 Provider、替换托管凭据、轮换已保存凭据的加密信封、查看/维护策略以及按依赖约束删除 Provider。 |
| 审计 | 查询审计事件，通过 SSE 接收实时事件。 |
| 设置 | 读取安全设置与运行状态，更换管理员登录密钥、开启或关闭二步验证，管理全局熔断。 |

界面提供浅色、深色及跟随系统主题，并支持窄屏布局、减少动态效果与高对比度环境。Windows 桌面端还提供系统托盘入口与熔断操作。

## 审批设备，再单独授权

1. 客户端先固定隧道 Pin，再运行 `hufu bind`，把短码通过可信渠道交给管理员。
2. 管理员核对待审批请求的指纹、主机与平台，批准该请求。也可在服务端本机运行 `hufud admin device approve <8-digit-code>`。
3. 创建或选择已有 Provider，在「设备权限」从列表点选仓库或软件包，再单独勾选允许的操作。查询文字不会生效，下载权限也不包含上传。
4. 客户端重试具体资源操作，并在审计页确认 ALLOW 或 DENY。

审批只使设备变为 active，不新增策略。无策略、设备非 active、资源不匹配或操作未显式授权时，访问被拒。只读授权不会隐含推送或发布：npm 使用 `npm:install` / `npm:publish`，Git 使用 `git:pull` / `git:push`。

暂停会取消设备现有受管连接并拒绝后续访问；恢复适用于 paused 设备。撤销为终态，不能通过恢复撤销设备重新启用，需重新登记相应身份。设备状态变化同时触发可撤销短期凭据的回收流程。

## Provider 与凭据
从首页或平台页点「连接平台」，按 [上游首次接入向导](upstream-first-connection.md) 准备、配置和验证。

当前可选的已支持类型是 npm Registry（存储类型 `registry`）、`genericgit` 与 `githubapp`。登记固定 HTTPS 上游地址，禁止含用户信息、查询和片段的 URL。资源访问由服务端注册的 Provider 与策略决定，不接受客户端指定任意出口。

`registry` 是一个存储类型、多个生态 driver。所选生态记录在 `config_json.driver`，由服务端固定，客户端不能覆盖：

| driver | 生态 | 动作 | 真实上游示例 |
| --- | --- | --- | --- |
| `npm`（默认） | npm Registry | `npm:install` / `npm:publish` | `registry.npmjs.org` |
| `pypi` | PyPI | `pypi:fetch` / `pypi:publish` | `pypi.org` |
| `cargo` | crates.io（sparse index） | `cargo:fetch` / `cargo:publish` | `index.crates.io` |
| `oci` | Docker Hub / GHCR 等 OCI 分发 | `oci:pull` / `oci:push` | `registry-1.docker.io` |
| `maven` | Maven 仓库（Nexus/Artifactory 等） | `maven:fetch` / `maven:deploy` | 私有仓库地址 |
| `nuget` | NuGet v2/v3 私有源 | `nuget:fetch` / `nuget:push` | 私有 feed 地址 |
| `gems` | RubyGems / 私有 gem server | `gems:fetch` / `gems:push` | `rubygems.org` |
| `composer` | Composer 镜像仓库 | `composer:fetch` | 私有镜像地址 |
| `hex` | Hex.pm 仓库 | `hex:fetch` | `repo.hex.pm` |

`composer` 与 `hex` 是只读驱动：它们没有客户端可见的发布路径，因此不提供写入动词，策略也无法授予一个不存在的动作。

无法自动枚举资源的上游可在「平台管理 → 登记可选资源」登记准确名称；登记只增加可选项，不会验证上游或授权设备。移除登记不会撤销已有权限。新规则必须在界面中点选资源；历史清单未经核验的名字仅能保留或收紧原规则。

授权界面按平台显示实际操作，例如 npm 的「安装 npm 包／发布 npm 包」、Docker 的「拉取容器镜像／推送容器镜像」和 Vault 的「申请临时凭据／撤销临时凭据」。已有授权和服务端动作标识不变。

各 driver 的凭据形态不同，由服务端决定，客户端不参与：

| driver | 凭据形态 |
| --- | --- |
| `npm` / `pypi` | `Authorization: Bearer <token>` |
| `cargo` | `Authorization: <token>`（裸 token，无 scheme） |
| `maven` / `nuget` / `gems` | HTTP Basic，token 作密码 |
| `hex` | `X-Hex-Api-Key: <token>`，并显式不发 `Authorization` |
| `oci` | 服务端按已授权资源换取的短期 Bearer |

各 driver 的路径文法与动作互不通用：`npm:install` 的授权不能满足 `pypi:fetch` 请求，一个生态的路径也不会被另一个生态解析。新增 driver 时按这个表扩展，不要把 npm 的行为泛化过去。

`oci` driver 的凭据语义与其余 driver 不同。分发注册表（Docker Hub、GHCR）**不接受 Basic 认证**：它对首次请求一律返回 `401` 加一个 `WWW-Authenticate: Bearer` 挑战，把调用方指向自己的 token 服务。因此 Provider 凭据栏填的是 PAT，但 PAT 只用于在 token 服务换票，不会直接出现在对注册表的请求上。服务端按已授权资源推导 scope（`repository:<name>:pull` 或 `pull,push`），换得短期 JWT 后以 Bearer 转发。

**挑战里的 realm 由注册表指定，不能被无条件信任**：恶意注册表可以借此把 PAT 引向任意 HTTPS 主机。`config_json.token_hosts` 是运维人员显式批准的 token 服务地址，只做 `host:port` 精确比对（`:443` 归一化），不接受通配符、路径或用户信息。Docker Hub 需要显式批准 `auth.docker.io`：

```json
{ "driver": "oci", "token_hosts": ["auth.docker.io"] }
```

创建 OCI 平台时也可以留空用户名和访问令牌，作为只读公共镜像源。此模式仅在有 `oci:pull` 仓库授权时匿名换票，不发送 Basic/PAT，也不允许发布。需要发布时，在平台凭据中保存具有上游写入权限的用户名与 PAT，并单独批准 `oci:push`。公共镜像若不需要经过虎符审计，可用 Docker 或 regctl 直接访问原上游，无需虎符凭据。仓库内的标签查询按仓库授权，不提供可暴露其他仓库名称的全库清单。

未批准的 realm 会让换票失败并按失败处理，PAT 不会被发出去。`token_hosts` 只对 `oci` driver 有效，其他 driver 填了会被拒绝。

其余三类上游各有独立的路由模式与凭据语义：

| kind | 平台 | 路由模式 | 动作 | 凭据 |
| --- | --- | --- | --- | --- |
| `oauth2git` | GitLab / Gitee / Gitea / Forgejo 等 | 服务端代理 | `git:pull` / `git:push` | refresh token（只写），服务端换取短期 access token |
| `vaultdyn` | HashiCorp Vault / OpenBao 动态引擎 | 动态租约 | `vault:lease_issue` / `vault:lease_revoke` | Vault token（只写），lease_id 加密托管 |
| `vaultkv` | Vault / OpenBao KV v2 | SecretStore 后端 | — | 仅替换 Provider 敏感凭据读写，不替换关系元数据 |

`oauth2git` 与 PAT Git 使用同一套 Git 资源文法，区别只在服务端如何取得 access token：凭据栏填 refresh token，服务端用它在 `token_url` 换取短期令牌，刷新令牌本身不下发客户端。Credential helper 协议没有变化。

`vaultdyn` 的 **lease_id 属于敏感撤销句柄**：它在把凭据交给设备**之前**就加密写入 `active_credentials`，且不下发客户端。撤销失败时记录保留 `revoke_pending` 并按退避重试，只有 Vault 确认后才标记 `revoked`。若 Vault 未返回 lease_id，该凭据会被直接拒绝——`active_credentials` 的约束要求 `vault_lease` 必须可撤销，不可回收的动态凭据不允许外发。目标进程拿到短期凭据后直连数据库/云 API，数据面不经 Hufu 中转。

数据库引擎读取 Vault/OpenBao 角色的动态账号，实际租期由上游角色决定。SSH 引擎仅支持一次性密码（OTP）：管理员创建平台时必须填写固定的目标 IP（`ssh_target_ip`），不支持主机名、带端口地址或设备临时指定目标；每个目标应建立独立平台和设备授权。SSH CA 证书签发不在此模式内。

`vaultkv` 不作为 `kind` 暴露：它是 `providers.secret_backend` 的可选后端，按 `docs/security.md` 的边界只替换敏感凭据的存取，不做一键切换，也不静默回退到明文。

凭据输入为只写：保存后清空，不提供“显示原文”或“复制密钥”；GET 响应只返回公开元数据及配置状态。管理员可用新的实际凭据替换托管值，替换操作经信封加密后保存。此处的“替换”是管理员提供新值，不表示向上游自动申请新凭据。

Provider 列表另有「轮换加密」：它**不改变凭据内容**，只对服务端已保存的那份凭据用新的数据密钥与随机数重封一次（信封加密的 DEK 与 nonce 重新生成，AAD 仍按 Provider 行绑定）。凭据本身不会被回显，操作同样需要五分钟内的密码复核，并写入 `provider.credential_rotated` 审计行。它适用于密钥版本更替后刷新信封，以及需要证明「服务端仍能解开当前托管值」的场景；若要换掉凭据本身，仍用「替换凭据」。Vault 等外部后端托管凭据的 Provider 会拒绝该操作，因为服务端不拥有那份密文。

## 管理员认证轮换

「系统设置 → 登录与安全」中：

- **更换管理员登录密钥**：核对当前密钥，写入新密码哈希和新的加密副本。原有会话失效，需要重新登录。
- **开启二步验证**：核对登录密钥后显示验证器设置密钥。在手机验证器里手动添加一个按时间生成动态码的账号，输入这串设置密钥。把验证器当前显示的 6 位数字填回管理台。通过才正式启用。开启后也会打开桌面版的登录提示。
- **关闭二步验证**：确认登录密钥及旧验证器的 6 位动态码。旧绑定随即失效；以后重新开启时需要添加新条目。调整后须重新登录。

首次启用前不会强制填写动态码。多人管理或远程访问管理台时，建议开启；不应直接对公网暴露管理端口。验证器的设置密钥和动态码都不是 CLI 的设备审批码。二步验证仅影响管理员登录，不改变已经授予 CLI 的资源权限。

已有策略、活跃凭据或审计历史引用的 Provider 不允许直接删除，避免破坏引用关系与审计链。按返回的业务错误处理依赖，不要通过直接删除审计记录解决。

## Step-up 与全局熔断

创建/删除 Provider、替换凭据、撤销设备、重试短票撤销与切换熔断等高危操作要求最近五分钟内完成密码复核。提示需要复核时，完成当前账号的密码确认后再提交；不能靠重放写请求绕过。

全局 Kill Switch 的持久化键为 `meta_config.global_kill_switch`。启用后阻断新业务授权，并取消进行中的受管会话；Admin 控制台和后台凭据撤销巡检继续运行。管理员主动恢复后再允许业务请求，原有设备和策略仍需通过正常校验。

## 实时审计

SSE 地址为 `/api/v1/events`，公开事件结构为 `AuditEvent{id,time,kind,outcome,correlation_id?}`。`correlation_id` 是服务端为每次请求生成的关联标识，随事件一并下发，用于在审计台账中定位同一请求的完整记录；没有可关联值时该字段省略。它是服务端生成的元数据，客户端不能提供或覆盖。该结构是实时通知，不是凭据传输通道；客户端可通过 Last-Event-ID 续传。慢消费者使用有界缓冲，必要时重新查询持久化审计，不把实时通知当成完整审计库替代品。

`GET /api/v1/audit` 的每条记录在 `id`、`time`、`kind`、`outcome` 之外还返回 `correlation_id`、`resource`、`reason`、`latency_ms`、`bytes_in`、`bytes_out`，供控制台展开查看；这些字段同样经过脱敏。

审计记录只追加，数据库触发器拒绝 UPDATE/DELETE；控制台不提供批量删除。高权限业务变更与审计同事务提交，审计写失败时业务写入失败。不要将认证头、密码、TOTP 种子或短票粘贴到审计原因、资源名称及其它自由文本中。
