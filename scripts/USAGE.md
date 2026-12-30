# 安全红线守门脚本

全量检查（在仓库根目录，用 Git Bash / MSYS / POSIX sh）：

```sh
sh scripts/check.sh
```

依赖仅为 Go 1.22+、Git 与标准 Shell 工具。Go 扫描器只使用标准库，不依赖项目业务包，不引入 Node.js 或 Python。扫描根目录默认为脚本所在仓库，与调用时的当前目录无关。

各项可独立运行；第二个参数可指定另一个扫描根目录：

```sh
sh scripts/check.sh proxy
sh scripts/check.sh logs
sh scripts/check.sh docs
sh scripts/check.sh headers
sh scripts/check.sh quality
sh scripts/check.sh all /absolute/path/to/repository
```

统一入口按 proxy → logs → docs → headers → quality 顺序执行，前项失败仍执行后续项。退出码 0 表示已执行项通过（必须同时检查 SKIP），非 0 表示违规、工具失败或参数错误；`go run` 会将扫描器的非零退出统一呈现为非零状态。直接编译扫描器时，其退出码为 0 通过、1 规则或工具失败、2 参数错误。

## 判定规则

| 检查 | 明确规则 | 输出与边界 |
| --- | --- | --- |
| proxy | 扫描 `internal/proxy/` 的 `.go` 源码及 `_test.go`；禁止 `io.ReadAll`、`io/ioutil.ReadAll`，同时按技术契约 §5.3 禁止 `bytes.Buffer`、`bytes.NewBuffer`、`bytes.NewBufferString` | Go AST 识别导入别名、多行调用、函数值引用；忽略注释和字符串示例。报告 `file:line: PROXY_BUFFER`。Buffer 一律保守拦截，避免整包缓存绕过。 |
| logs | 扫描第一方 `.go` 源码及测试中的 `log.Print* / Fatal* / Panic* / Output`、`slog.Debug/Info/Warn/Error/Log/LogAttrs/With/Group`（含 Context 变体）、`fmt.Print* / Fprint*`，以及常见 log/logger、audit 接收者或导入路径含 audit 的调用 | 参数 AST 中出现 token、secret、password、passwd、authorization、private_key/PrivateKey 等片段，或独立的 PAT/JWT/Cookie 标识符即拦截；兼容 snake_case/camelCase，`path` 和 `dispatch` 不因包含 pat 字母误报。嵌套参数、多行调用、`Header.Get("Authorization")` 和敏感键索引也检查。报告敏感表达式所在 `file:line: SENSITIVE_OUTPUT`，不打印原始源码或值。 |
| docs | 递归扫描公开文档 `.md/.markdown/.txt/.rst/.adoc/.html/.htm`，仅排除 `docs/internal/` 子树 | 出现 TODO、FIXME、TBD、WIP、placeholder、unimplemented、not [yet] implemented、not yet supported、coming soon、planned feature、will support、will be implemented，或“未实现/待实现/尚未实现/计划实现/规划中/开发中/待开发/阻塞中/占位/即将支持/未来支持/后续支持”，即报告 `file:line: PUBLIC_DOC_UNIMPLEMENTED`。匹配不区分英文大小写；代码块、HTML 注释和公开旧版目录也检查。 |
| headers | 扫描 `cmd/`、`internal/` 的每个第一方 Go 文件及测试，要求 package 前有文件头块注释，或紧邻 package 的解释性注释块 | 缺失则报告 `file:line: FILE_HEADER`。只有 `go:build`、`+build`、`go:generate` 等工具指令，或只有生成标记，不算注意事项注释。结构门禁检查注释存在性，注释是否准确描述文件约束仍需代码评审。 |
| quality | 实际运行 `go vet ./...`、对全部第一方 Go 文件运行 `gofmt -l`、`git diff --check` 与 `git diff --cached --check` | 输出 RUN/PASS/FAIL 与工具原始诊断；gofmt 有文件输出也视为失败，扫描器不自动改写文件。Git 检查覆盖暂存及未暂存的已跟踪差异。 |

第一方 Go 文件遍历明确排除 `references/`、`docs/internal/`、`vendor/`、`testdata/`，以及隐藏目录和 `node_modules/`；每次执行均打印 SCOPE 说明，因此不会把第三方参考项目和故意违规的隔离样本当作生产代码。`go vet ./...` 按 Go 原生模块/包发现语义执行，其余 AST 和 gofmt 检查使用上述第一方文件列表。符号链接 Go 源文件与公开文档拒绝扫描并返回失败，避免静默漏检；目录链接不跟随。扫描错误、解析错误、文档行超限等均失败关闭。

logs 是保守的词法/语法门禁，不是跨函数污点分析：不会证明整个结构体、改名后的别名或自定义日志封装已脱敏，也不将 `redact(token)` 自动视为安全。应先完成实际脱敏，再将无敏感内容的结果传给日志，并结合契约 §4.3 的脱敏器测试与代码评审。docs 的未完成标记同样不能证明一个自称“已实现”的功能真实存在；公开说明仍须与实现及验收证据核对，不提供跳过注释。

## 缺失目录、Go 包和 Git 的语义

- `internal/proxy/` 缺失或没有 Go 文件：proxy 打印具体 SKIP 原因。
- 没有第一方 `.go`：logs、gofmt 打印 SKIP。
- `docs/` 缺失：docs 打印 SKIP；公开文档数为零时明确显示 scanned 0。
- 缺少 `go.mod` 或没有 Go 包：跳过 vet 并打印原因；存在包时执行真实的 `go vet ./...`，不吞掉依赖、构建标签、工具链等错误。quality 不替换为 nogui vet，也不自动下载/修改项目依赖配置。
- ROOT 不是 Git 仓库根：Git 检查打印 SKIP，避免检查到上层仓库；缺少 Go 工具链或其他实际执行的命令失败则非零退出。

SKIP 表示该项未检查，不能把含 SKIP 的结果当作该项验收通过。`git diff --check` 天然不覆盖未跟踪文件；这些文件中的 `.go` 仍会被 AST 和 gofmt 扫描。

## 可复跑正负向自测

```sh
sh scripts/selftest.sh
sh scripts/selftest.sh positive
sh scripts/selftest.sh negative
```

自测先用 Go 标准库构建独立扫描器，再在 `scripts/testdata/.work.XXXXXX/` 创建隔离的临时 Go 模块/Git 仓库。样本均以 `.go.txt` 或 `.md.txt` 保存，不会进入主项目 `go build` / `go vet`；临时目录位于 Go 自动排除的 testdata 下，退出时删除。不修改项目 `go.mod`、源码或文档。所有字段均为未赋值形参，不存储真实或仿真可用凭据。

每个用例输出实际 COMMAND、实际 EXIT 与预期值，并断言具体文件行号。负向自测自身退出 0 表示内部的违规检查确实退出 1 且位置正确；出现漏报、错误退出码或错误位置则自测退出非零。

覆盖范围：

- 正向 5 例：干净 Go 包/公开文档全通过；缺少 Go 模块及所有目标目录时优雅跳过；存在 go.mod 但没有 Go 包时跳过 vet；文件头块注释/紧邻 package 的注释（含构建标签）通过；四个指定排除目录内的违规 Go 代码不污染扫描。
- 负向 12 例：代理 ReadAll（含别名 ioutil）及 Buffer；全部敏感字段、多行日志、审计调用、认证头；英文/中文公开占位文档；统一入口失败后继续汇总；代理与日志的 `_test.go`；gofmt、vet、未暂存和已暂存 whitespace 错误分别拦截；缺失文件头及只有构建标签的核心文件分别拦截。

实际运行记录保存于同目录的 `receipt-positive.txt`、`receipt-negative.txt` 和 `receipt-repository.txt`；其中临时路径仅用于关联当次证据，目录已由自测清理。当前仓库只有 docs/internal 时，公开文档明确输出 `PASS docs: scanned 0 public documents; docs/internal excluded`。

自测只验证此静态门禁及工具失败传播；代理内存上限、真实脱敏行为和集成链路测试仍按技术契约 §7.2 分层实现。

## 其他脚本一览

`check.sh` 是红线门禁；本目录还有构建、验收、发布与清理脚本，各自独立可跑。下表是唯一索引，新增脚本请在此登记。

| 脚本 | 用途 | 何时运行 |
| --- | --- | --- |
| `build.sh` | 构建 `hufu`、`hufud`、`hufud-desktop` 到 `bin/<os>-<arch>/` | 每次改动后的本地构建 |
| `check.sh` | 红线门禁（proxy / logs / docs / headers / quality） | 提交前必跑 |
| `selftest.sh` | 门禁自身的正负向自测，证明它真的会拦截 | 修改 `guard/` 或 `check.sh` 后 |
| `verify-agent-skill.sh` | 分布式 `agent-skill/` 与真实 CLI help 逐节点比对 | 改 CLI 命令/旗标后必跑 |
| `e2e/run-all.mjs` | 统一 E2E 入口（web / desktop / windows / cli） | 提交前与发版前 |
| `e2e/windows-desktop-loop.mjs` | Windows 操作者体验验收（仅点真实按钮） | 改动桌面壳或控制台后 |
| `verify-deploy.sh` | 部署产物静态校验；有容器引擎时真实构建探活 | 改 `deploy/` 后 |
| `release.py` | 跨平台发行打包与 `.sha256` | 发版时 |
| `package-agent-skill.sh` | 打包 `agent-skill/` 分发包 | 发版时 |
| `prune-e2e-evidence.sh` | 清理 `docs/internal` 下过期的 E2E 运行目录 | 证据目录堆积时（支持 `--dry-run`） |
| `dev/stream-console.mjs` | 把运行中的桌面窗口画面**流式**写盘（CDP screencast） | 看真实观感、排查界面问题 |
| `dev/drive-console.mjs` | 按 JSON 步骤脚本驱动窗口（点击/填入/断言/截图） | 复现界面问题、验证交互 |
| `e2e/steps/console-full-sweep.json` | 五个页面全部功能的一次性扫掠（175 步） | 改动界面后自查有没有按钮失灵 |
| `../.agents/skills/debug-window/` | 调试窗口的完整方法（含隐身调试与踩坑点） | 改界面之前先读 |

`e2e/` 下的各套件会把完整证据写进 `docs/internal/<套件>/run-<UTC>/`（截图、当时的数据库副本）。这些目录被 `.gitignore` 排除，但会在本机持续增长，因此 `prune-e2e-evidence.sh` 只保留**每个套件最新一次**以及**被文档明确引用**的运行目录，其余删除。删除前建议先 `--dry-run` 看清单。

## 画面流：`scripts/dev/stream-console.mjs`

`page.screenshot` 在这台 WebView2 环境里会等字体等到超时，一次性 `Page.captureScreenshot` 也可能挂住，所以看界面改用推帧：

```sh
# 自己起一个私有实例并在五个页面间切换
node scripts/dev/stream-console.mjs --spawn --seconds 14 \
  --plan "overview,devices,providers,audit,settings" --out .tmp/frames

# 附着到已经开着调试端口的窗口，只看某一页
node scripts/dev/stream-console.mjs --cdp 19290 --view audit --seconds 8 --out .tmp/frames
```

关键约束：**Chromium 只在合成器产生新帧时才推帧**，页面空闲时就只有一帧然后静默。所以工具必须制造"损伤"——按 `--plan` 切视图/滚动，间隔里用指针扫掠触发重绘（`--no-cursor` 可关）。这就是它和"截一张图"的根本区别。

输出：`<out>/*.jpg` 按序号+时间戳命名，`manifest.json` 记录每帧时间戳、页面尺寸、字节数、`cdp_port`、被 ack 的帧数与去重丢弃数。逐字节相同的帧默认丢弃（`--keep-dupes` 可保留）。

退出码：0 至少拿到一帧；2 一帧都没有；3 工具自身失败（找不到构建产物、端口没起来等）。
