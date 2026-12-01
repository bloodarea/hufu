# M3-04 真实 hufud 浏览器 E2E

此目录只包含测试驱动，不替换 hufud、Admin API、认证、SQLite、mTLS、C4、ACL 或审计总线。执行命令会从当前工作树构建真实二进制，因此并行源码修改应先稳定再作最终验收。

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
