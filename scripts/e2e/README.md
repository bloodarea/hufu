# 真实 hufud 端到端复验

本目录提供统一入口 `run-all.mjs`，以及它调度的三个套件：浏览器/Web 版 E2E、Windows 桌面版业务闭环、以及 CLI/Git/npm/短票的真实链路 E2E。

| 套件 | 覆盖 | 断言 |
| --- | --- | --- |
| `web` | M3-04 (a)-(e)：SPKI 复制、零明文回显、UI 审批、只读策略、SSE 实时审计 | 7 |
| `desktop` | 桌面壳渲染、免密/密码双入口、控制台建上游、CLI 接入、最小权限、代理、审计链、凭据轮换 | 42 |
| `windows` | **Windows 操作者体验**：首启动免密入口、窗口内读凭据、一键接入并回传审批短码、窗口内审批/建上游/授权、CLI 真实受管读取、越权写入被拒且"拒绝"不被伪装成上游故障、审计可见 | 28 |
| `cli` | `admin init` 引导、npm 代理、Git 代理、GitHub App 短票直连 | 3 个 Go 测试 |

## 统一入口

```bash
node scripts/e2e/run-all.mjs                 # 运行全部套件
node scripts/e2e/run-all.mjs --only=web       # 只跑 Web 套件
node scripts/e2e/run-all.mjs --only=desktop  # 只跑桌面套件
node scripts/e2e/run-all.mjs --only=windows  # 只跑 Windows 操作者体验套件
node scripts/e2e/run-all.mjs --only=cli      # 只跑 CLI/Git/npm 套件
node scripts/e2e/run-all.mjs --offline        # 跳过依赖公网出口的代理证明
```

统一入口先把各套件需要的全部 Go 目标各编译一次（`hufud`、`hufud-desktop`、`hufu`、`m3-driver`），再通过 `HUFU_E2E_SHARED_BIN` 把这些产物交给各套件复用，因此一套完整复验只付一次编译成本。各套件仍然各自建立独立的部署状态与证据目录，互不影响。

聚合回执写入 `docs/internal/e2e-all/run-<UTC时间>/`，包含每个套件的结果、断言计数、耗时、证据路径，以及本次实际编译的二进制与其 SHA-256。退出码 0 表示全部通过，2 表示至少一个套件失败——失败套件的日志同时落盘为 `suite-<name>.log`。

单独运行某个套件仍然可行（`node scripts/e2e/m3-04.mjs`、`node scripts/e2e/desktop-loop-e2e.mjs`、`node scripts/e2e/windows-desktop-loop.mjs`）；此时该套件会自行编译所需二进制。

`windows` 套件只在 Windows 上运行（桌面壳与 WebView2 是 Windows 专属），其他平台明确 SKIP 而不是假绿。它断言的是**操作者视角**：每一步都点产品真的按钮，而不是用 HTTP 跳过界面；证据目录还保留首启动、凭据、接入、授权、审计五张截图。

此目录只包含测试驱动，不替换 hufud、Admin API、认证、SQLite、mTLS、C4、ACL 或审计总线。执行命令会从当前工作树构建真实二进制，因此并行源码修改应先稳定再作最终验收。

## Linux 无桌面的真实 CLI 复验

这条路径不需要系统密钥环或 Windows 桌面壳。需要 Go、Git 和 npm。
本地模拟上游使用临时数据与合成凭据，不会联系生产仓库。

```bash
env -u npm_config_http_proxy -u NPM_CONFIG_HTTP_PROXY -u PIP_PROXY \
  CGO_ENABLED=0 HUFU_RUN_CLI_E2E=1 HUFU_CLI_E2E_HEADLESS=1 \
  GOFLAGS='-buildvcs=false -tags=nogui,purego' \
  go test -count=1 ./internal/runtime \
  -run '^TestRealCLI(AdminInitThenLogin|BindApproveAndProxy|GitHelperShortToken)$'

CGO_ENABLED=0 HUFU_RUN_CLI_SMOKE=1 HUFU_CLI_E2E_HEADLESS=1 \
  GOFLAGS='-buildvcs=false -tags=nogui,purego' \
  go test -count=1 ./cmd/hufu -run '^TestExecutableCLIReceipts$'
```

`HUFU_CLI_E2E_HEADLESS` 只让测试显式选择临时加密文件，不修改 CLI 默认的
系统密钥环。运行 `python3 scripts/e2e/linux-headless-enrollment.py` 可以再核对
Linux 无密钥环时不会静默降级，以及未审批/错误口令/不安全权限的拒绝。
该脚本可用 `HUFU_CLI_TEST_SERVER` 与 `HUFU_CLI_TEST_CLIENT` 指向刚编译的真实二进制。

## 运行

在仓库根目录执行：

```bash
npx playwright --version
# 若本机没有 Chromium：
npx playwright install chromium
node scripts/e2e/m3-04.mjs
```

需 Go、Node.js、Playwright。优先使用 `playwright` 已安装包，其次使用 Windows `npm-cache/_npx` 中 `npx playwright` 安装的包。浏览器优先 Playwright Chromium，再尝试已安装的 Edge/Chrome，全部均为真正的 headless 模式；没有可启动浏览器时明确失败，不使用 DOM 假桩替代。

可用 `HUFU_E2E_OUT=docs/internal/m3-04-e2e/<新目录>` 指定输出；路径必须在该证据目录内。默认每轮生成带 UTC 时间的独立目录，不覆盖旧回执。退出码 0 表示所有断言和清理通过；2 表示 PARTIAL，具体见回执。`GOCACHE` 原样继承，不设置新缓存路径。

## 断言和证据

- 登录：真实表单、Argon2id 密码和 TOTP、CSRF、204 登录及 200 会话。
- (a)：读取 Admin 指纹、点击复制、读取真实浏览器剪贴板，与启动日志 `admin_spki` 完全相等；另验 tunnel 指纹与 `hufu trust add` 命令。
- (b)：生成一次性的合成 `ghp_` 测试值，经 Provider 表单保存；检查 DOM/输入值、GET JSON、Playwright `response` 事件中响应正文/头、CDP 的实时 SSE 正文。不会记录合成 PAT 本身。初始未登录的 401 若浏览器未保留响应体，会单独计数；PAT 提交后的任何响应体不可读都会使 Network 断言失败。
- (c)：内存中生成独立 Ed25519 设备，经真实固定 tunnel SPKI 的 mTLS/C4 两阶段 BindRequest 产生 pending 请求；先证明 Ping 为 `UNAUTHENTICATED`，再通过 UI 短码审批，检查 active/Ping 成功/策略数仍为 0。不会触碰共享的 `hufu-client` keyring 条目。
- (d)：只通过 UI 保存 `npm:install`，独立 GET 验证没有写动作，再对真实 hufud 发送 GET/PUT C4 请求，检查 200 和 403/拒绝原因，以及 DENY 未触达上游。
- (e)：audit 页保持真实 EventSource，以真实 C4 GET/PUT 产生 ALLOW/DENY；检查 5 秒内 SSE 到达、C9 字段、DOM 决策/时间/关联 ID 和无批量删除按钮。当前 C9 四字段契约不含 `correlation_id`，该子断言会如实失败，直到契约与实现明确扩展；不会从数据库字段冒充 UI 展示。
- 每轮输出 JSON、步骤日志、启动日志和 1920×1080 PNG；记录清理的进程结果、监听端口关闭及临时目录不存在。

## 确定性上游边界

hufud 是完整真实服务。唯一测试上游是驱动内的临时环回 HTTP Registry fixture。UI 保存 Provider 的名称、加密 PAT、策略后，只将该隔离 Provider 的 `base_url` 改为 fixture 地址并显式设 `allow_private_network=true`。这避免假 PAT 发往第三方，也令读成功断言不依赖互联网。其余授权路径完全由真实 hufud 执行。

若 UI 审批/策略尚不可用，脚本可在记录 UI FAIL 后，以真实管理员 CLI 或已成功的诊断审批 API 激活设备，并插入一条**明确标记的审计测试策略**，只用于隔离验证 (e)。这种诊断夹具不会使 (c)/(d) 转为 PASS。任何设备都必须先经过真实审批，不会直接插入 active 设备。

## 清理

正常路径在 `finally` 关闭浏览器、结束驱动、结束临时 nogui hufud，再验证所有已记录端口关闭并删除临时目录。Windows 的测试进程结束可能表现为 SIGTERM，属于明确终止；不声称完成了 SIGINT 优雅退出验收。

若外部强制取消任务导致 `finally` 未执行，可运行恢复工具：

```bash
node scripts/e2e/recover-cleanup.mjs <本轮精确临时目录> <证据目录/recovery-cleanup.json> <admin端口> <tunnel端口>
```

它只接受 OS 临时根目录下、名为 `hufu-m3-04-*` 的**精确已存在目录**；先通过 Win32_Process 的精确可执行文件路径确认不存在所属存活进程，再验端口关闭，最后删除目录。不按泛化进程名结束用户程序。

## 文件

- [浏览器编排器](./m3-04.mjs)
- [真实 C4 / 临时管理员测试驱动](./m3-04-driver.go)
- [外部取消后的清理核对工具](./recover-cleanup.mjs)
- [验收证据与报告](../../docs/internal/m3-04-e2e/)

## Windows 桌面版业务闭环复验

`desktop-loop-e2e.mjs` 用一条命令从零复验桌面版是否真的可用。它不依赖任何预置状态，也不替换任何产品逻辑：所有状态变更都经由产品自身的 HTTP API、CLI 或界面，所有断言都读回产品真实状态。

```bash
node scripts/e2e/desktop-loop-e2e.mjs
```

流程：

1. 构建 `hufud`（`nogui`）、`hufu` CLI 与 Windows 桌面壳三个真实二进制。
2. 用 `hufud admin init` 在全新数据目录创建管理员，读取它打印一次的 TOTP 种子。
3. 启动真实 Wails + WebView2 桌面壳，并开启 `HUFU_DESKTOP_DEBUG_PORT` 可选 CDP 端口。
4. 通过 CDP 驱动真实窗口：校验窗口标题与 Admin HTTPS，然后按产品当前状态走**两条合法入口之一**——`admin init` 不写 `admin_password_login` 行，所以全新部署下桌面壳直接免密进入控制台（断言 `/api/v1/session` 返回 200）；若密码登录已开启，则走密码 + TOTP 的完整仪式。脚本会先探测表单是否可见再决定走哪条，不会把「元素存在但隐藏」当成产品故障。
5. 在控制台创建上游 Provider、执行 step-up、确认凭据从不回显。
6. CLI `trust add`（带外 SPKI 固定）→ `bind` → 服务端 `admin device approve` → `status --connect`。
7. 授予最小权限（仅 `npm:install`），确认未隐含 `npm:publish`。
8. 用真实 `npm` 经 C4 代理解析受管包，并从审计台账确认 ALLOW 行与 correlation id。
9. 尝试另行申请 publish 权限，确认原只读授权未被扩张。
10. 轮换管理员密码（`PUT /api/v1/settings/auth`）：断言 204、响应体不含新密码、旧会话立即 401、控制台可重新引导；随后开启「需要密码登录」并**清空 Cookie 模拟下一次启动**，用轮换后的密码 + `admin init` 的种子完成真实仪式登录，同时确认旧密码不再能换取 step-up。

**受管包必须属于所声明的 scope**：桥接只接管 `<scope>/<pkg>` 形式的请求，无 scope 的包会被 npm 直连公共 registry 而完全绕过代理——那样即使断言通过也不能证明代理生效。脚本会在启动时校验这一配对并直接拒绝运行。

可用环境变量：

| 变量 | 作用 |
| --- | --- |
| `HUFU_E2E_OUT` | 证据目录（默认在 `docs/internal/desktop-loop-e2e/` 下按 UTC 新建） |
| `HUFU_E2E_PACKAGE` | 受管 scoped 包（默认 `@types/node`） |
| `HUFU_E2E_SCOPE` | 桥接 scope，默认取自包自身的 scope |
| `HUFU_E2E_REGISTRY` | 上游 registry（默认 `https://registry.npmjs.org/`） |
| `HUFU_E2E_OFFLINE` | 设为 `1` 时跳过依赖公网出口的代理证明；初始化、登录、设备接入、最小权限等本地断言照常执行，并在回执中明确标注代理路径未被验证 |

每轮生成独立证据目录，含 5 张实机截图、`receipt.json`/`receipt.log`、`desktop.log`、`audit-raw.json`，以及被保留的部署数据库（便于从真实台账行诊断失败）。退出码 0 表示 42 项断言全部通过；2 表示存在失败项。

**前置依赖：Playwright 必须可用。** 桌面套件通过 Playwright 的 CDP 连接驱动真实 WebView2 窗口，缺少该包时套件会以 `Playwright is required for the desktop loop` 直接失败——这是环境缺失，不是产品故障，别误读成桌面壳坏了。安装一次即可：

```bash
npx playwright --version        # 首次运行会安装包，输出类似 1.65.2
npx playwright install chromium # 仅在需要时补浏览器（桌面套件连的是 WebView2，但 Web 套件要自己的 Chromium）
```

解析顺序是 `require('playwright')`，其次是 `%LOCALAPPDATA%\npm-cache\_npx\*\node_modules\playwright`，因此 `npx` 装过一次就够；也可以设置 `NODE_PATH` 指向已安装的包。

桌面壳默认不开启调试端口；只有显式设置 `HUFU_DESKTOP_DEBUG_PORT` 时才会附加 `--remote-debugging-port`，普通的 SPKI 固定行为不受影响。

## 复验脚本自身的负向验证

复验脚本的价值取决于它是否会如实失败。以下两条负向自测已人工执行并确认：

- **无 scope 的包必须被拒绝**：`HUFU_E2E_PACKAGE=left-pad node scripts/e2e/desktop-loop-e2e.mjs` 直接以非零退出，提示该包不在受管 scope 内——否则 npm 会直连公网 registry，代理完全不被使用而断言仍可能通过。
- **错误 TOTP 必须导致失败**：把登录动态码替换为 `000000` 后，脚本报告 `FAIL: timed out waiting for desktop login to complete` 与 `RESULT FAIL`，不会误报通过。

### OCI image push and pull (local HTTPS fixture)

Enable `HUFU_RUN_OCI_E2E=1` together with `HUFU_RUN_CLI_E2E=1` and put
`regctl` (tested: v0.8.3) on PATH. Run the real CLI test
`go test ./internal/runtime -run '^TestRealCLIBindApproveAndProxy$' -count=1 -v`.
The test imports an isolated one-layer image using `regctl` through
`hufu serve`, then exports it through a separate bridge and compares the
layer digest. The authenticated registry fixture and token service are local;
this does not require Docker Engine or verify any public registry account.

## 首次接入向导浏览器验收

使用最新编译的 `hufud`、Python Playwright 和 Chromium。在仓库根目录运行：

```bash
HUFU_WEB_BINARY=/path/to/hufud HUFU_CHROMIUM=/path/to/chromium \
  python3 scripts/e2e/hufu-web-provider-wizard.py
```

脚本启动独立的本机临时实例，验证所有平台入口、准备／填写／保存、窄屏及键盘操作、
凭据清理和既有凭据管理。保存操作使用真实服务端，凭据全部为合成数据；
网络检查真实验证内部地址不会被探测，并通过浏览器测试桩复验失败、重试和 HTTP 401 文案。
通过不代表已经登录、读取或发布到真实厂商账户。

## 浏览器管理员复核与 CLI 仓库授权回归

先构建本次工作树的 Linux `hufud` 和 `hufu`，再执行：

```bash
HUFU_WEB_BINARY=/absolute/path/hufud HUFU_CHROMIUM=/absolute/path/chromium \
  python3 scripts/e2e/hufu-web-session-repo-scope.py
# 在同一浏览器会话老化五分钟，再执行一次，覆盖服务器真实到期：
HUFU_TEST_REAL_STEP_UP_EXPIRY=1 HUFU_WEB_BINARY=/absolute/path/hufud \
  HUFU_CHROMIUM=/absolute/path/chromium python3 scripts/e2e/hufu-web-session-repo-scope.py
```

使用真实 Playwright Chromium、CLI 和临时 TLS Git 服务。首次最终提交触发管理员确认，后续操作复用同一服务器窗口并验证不会续期；测试用 CLI 接入后必须由浏览器审批，获准的设备仍需单独添加仓库权限。一个测试平台凭据支持两条真实只读操作，未授权的第三个仓库不触达测试源。GitHub App 的仓库登记和精细授权只验证本地 UI/API，并不联系 GitHub 或使用商业账户。所有监听与合成凭据均临时建立在本地；只有隔离数据库内的测试 Gitea 平台显式开启环回测试路由。
