# hufu v0.1.0 CLI

客户端命令、参数和类型以实际 `hufu --help` 及 [机器可校验 CLI 合约](../agent-skill/cli-contract.tsv) 为准。自动化调用者还可使用 [Agent Skill](../agent-skill/SKILL.md)。初次部署见 [快速上手](quickstart.md)。

## 通用参数

```text
hufu [command]
```

| 参数 | 默认值 / 作用 |
| --- | --- |
| `--data-dir <directory>` | 客户端配置目录；未提供时依次使用 `HUFU_DATA_DIR`、OS 用户配置目录下的 `hufu`。不是私钥导出路径。 |
| `--server <host:port>` | 业务隧道地址；可由 `HUFU_SERVER` 提供。不要填 Admin HTTPS URL。 |
| `--timeout <duration>` | 默认 `15s`，用于连接及控制请求，不是整个子进程运行时限。 |
| `--spki-pin-only` | 显式允许在 SPKI 已匹配时忽略主机名不匹配；默认关闭，不能作为自动重试策略。 |
| `--help`, `-h` | 查看命令帮助。 |
| `--version`, `-v` | 仅根命令提供，输出 `v0.1.0`。 |

四个配置参数可被子命令继承。`trust add` 有自己的必填 `--server`，必须放在 `trust add` 之后。以下使用 `hufu` 表示 PATH 中的可执行文件；PowerShell 当前目录运行时改用 `.\hufu.exe`。尖括号中的内容需要替换为实际值。

## 一条命令接入：connect

```text
hufu connect <access-code>
hufu connect <access-code> --json
```

接入码由服务端控制台概览页显示，形如 `HU1-044K2-CHQ5R-…`。它包含服务器地址、端口与隧道 SPKI 指纹，因此一条命令即完成「固定指纹 → 申请绑定」，并输出 8 位审批码。

接入码是**带外信任根**：由服务端本地界面显示、由人抄录或扫码，不经网络传输，也不从被连接的一端推导。它用 Crockford base32 编码（`I`/`L` 视作 `1`，`O` 视作 `0`）并带 CRC 校验，抄错会被拒绝而不是连到错误的服务器。

校验失败时命令以非零退出并给出可操作提示：校验和不符→「疑似抄错字符」，指纹与已有记录冲突→拒绝覆盖。**该命令不会自动批准设备**，审批仍需服务端人工操作。

## 固定信任：trust add

```text
hufu trust add --server <host:port> --pin sha256:<tunnel-spki-hex>
hufu trust add --server <host:port> --pin sha256:<primary-hex> --pin sha256:<transition-hex> --json
```

`--pin` 是可重复的 `stringArray`，用于主 Pin 和轮换过渡 Pin；`--server` 与 `--pin` 都必填。必须通过可信带外渠道核对 `tunnel_spki`，没有信任记录时不会静默 TOFU。

**Admin SPKI 与 tunnel SPKI 是两个不同指纹。`trust add` 只接受隧道证书对应的 tunnel SPKI，不能用 admin SPKI 替代。** 成功时 `--json` 输出 `{"trusted":true}`。

## 设备绑定：bind

```text
hufu --server <host:port> bind
hufu --server <host:port> bind --json
```

需要先固定信任。CLI 自行生成/加载 Ed25519 设备身份、请求随机挑战并签名；无须手工构造协议字段。成功返回 8 位短码与 pending 状态；默认 300 秒内由管理员审批。审批只激活设备，不创建资源策略。未审批设备不能访问受管资源。

设备私钥由 OS keyring 保护；安全存储不可用时明确拒绝，不静默写入明文文件。不要通过删除身份或盲目信任新 Pin 处理权限拒绝。

## 状态：status

```text
hufu status --json
hufu --server <host:port> status --connect --json
```

不带 `--connect` 时检查本地配置与身份摘要；带 `--connect` 时探测固定 Pin 的 TLS 控制会话。结构化字段及枚举见 [JSON 输出说明](../agent-skill/json-output.md)。

连接探测失败时仍可能退出 0，并输出 `connection: unavailable`，脚本必须读取字段判断。连接成功不代表有权访问特定仓库或包。

## 子进程代理：exec

```text
hufu exec [options] -- <npm|git> [args...]
```

所有 Hufu 参数放在 `--` 前；之后全部交给子进程。仅支持 npm/Git 可执行文件及其 `.exe`、`.cmd`、`.bat` 名称。

| 参数 | 用途 |
| --- | --- |
| `--provider <id>` | 必需，已有受管 Provider 的标识；可用 `HUFU_PROVIDER`。 |
| `--scope <@scope>` | npm 必需；可用 `HUFU_NPM_SCOPE`。 |
| `--upstream <https-base-url>` | Git 必需；可用 `HUFU_GIT_UPSTREAM`。URL 不得包含用户信息、查询或片段。 |
| `--allow-publish` | 显式开启本地 npm publish 转发；仍需服务端策略许可。 |
| `--allow-push` | 显式开启本地 Git push 转发；仍需服务端策略许可。 |

示例（Provider、scope、仓库和权限都须由管理员事先配置）：

```text
hufu --server <host:port> exec --provider <npm-provider-id> --scope @team -- npm install @team/package
hufu --server <host:port> exec --provider <git-provider-id> --upstream https://git.example.com/ -- git clone https://git.example.com/team/repo.git
hufu --server <host:port> exec --provider <git-provider-id> --upstream https://git.example.com/ --allow-push -- git push
```

npm 使用临时 npmrc 与 `NPM_CONFIG_USERCONFIG`；genericgit 使用进程级 Git URL 改写和回环认证。临时配置只包含回环地址及进程生命周期内的能力令牌，不含上游 PAT；不会修改用户全局 `.npmrc` 或 `.gitconfig`。子进程结束或中断后关闭桥接并清理临时文件。

子进程 stdout/stderr 直接透传，**exec 没有包装层 `--json`**。子进程非零退出码会透传，中断映射为 130。客户端开启写入转发不会扩大服务端权限；`npm:publish`、`git:push` 都需要显式授权。

## GitHub App 短票：git-helper

```text
hufu git-helper <get|store|erase>
```

这是供 Git credential helper 协议调用的入口，恰好接收一个动作；没有 `--json`。Git 通过 stdin 提供 `protocol=https`、`host`、`path`，以空行结束。获得授权的 `get` 返回 `username=x-access-token` 与短期密码字段；让输出直接流向 Git，不打印、捕获、记录或持久化短票。

`store`、`erase` 是 no-op，不落盘、不连接服务端、不转交其它 helper。操作上限 30 秒，通用连接/控制超时默认仍为 15 秒。GitHub App 长效私钥只保留在服务端；签发的单仓库短票有期限并支持主动撤销。helper 的具体安装遵循运营者批准的 Git 配置。

## 补全与帮助

`hufu completion bash|fish|powershell|zsh` 生成对应 shell 的补全脚本；四者支持布尔参数 `--no-descriptions`，不输出 JSON。检查脚本后再决定是否加载，不要自动修改 shell profile。

使用 `hufu <command> --help` 或 `hufu help <command>` 查看某个节点，例如 `hufu trust add --help`。只有 `trust add`、`bind`、`status` 提供本地 `--json` 参数；不要把它推广到所有子命令。

## 策略拒绝的诊断

被服务端策略拒绝的请求以**普通 HTTP 响应**返回，而不是被包装成上游故障：

| 服务端判决 | 子进程看到 | 含义 |
| --- | --- | --- |
| 无匹配策略 / 权限不足 | `403`，响应体含 `NO_MATCHING_POLICY` 等机器可读原因 | 缺少显式授权，去控制台加规则 |
| 设备或上游已停用 | `403`，原因说明是哪一侧停用 | 先恢复设备/上游 |
| 全局熔断开启 | `503` | 管理员已开启熔断 |
| 上游真的失败 | `502` | 网络或上游问题，不是权限问题 |

这条区分很重要：以前越权写入会显示成 `502 Bad Gateway`，操作者会误以为 npm 官方故障。现在 `npm` 会打印 `403 Forbidden`，并在同一行给出原因码。
