# hufu v0.2.0 CLI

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
| `--identity-file <path>` | 显式选用加密的客户端设备身份文件；必须和下面的参数一同提供。 |
| `--identity-passphrase-file <path>` | 只从当前用户独享的文件读取解锁口令。 |
| `--help`, `-h` | 查看命令帮助。 |
| `--version`, `-v` | 仅根命令提供，输出 `v0.2.0`。 |

配置参数可被子命令继承。`trust add` 有自己的必填 `--server`，必须放在 `trust add` 之后。以下使用 `hufu` 表示 PATH 中的可执行文件；PowerShell 当前目录运行时改用 `.\hufu.exe`。尖括号中的内容需要替换为实际值。

## 无钥匙串的 Linux 环境

客户端默认使用系统钥匙串；不可用时拒绝接入，不会自动写身份文件。确实要在没有钥匙串的环境接入时，在使用设备身份的命令上显式提供两个参数：

```sh
hufu --identity-file ./device.identity --identity-passphrase-file /run/hufu/device-passphrase bind --json
hufu --identity-file ./device.identity --identity-passphrase-file /run/hufu/device-passphrase status --connect --json
```

上例省略了服务器和数据目录配置；仍需先固定服务端隧道指纹，并由管理员批准。口令文件需由当前用户独享（Linux 权限 `0600`），可有一个末尾换行。不要把口令或口令文件提交到仓库。首次绑定只创建加密身份文件；口令错误或权限不安全时拒绝继续，不覆盖已有身份。已用钥匙串接入的设备不会自动迁移到文件模式。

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
hufu exec [options] -- <npm|git|pip|twine|cargo|registry-http> [args...]
```

所有 Hufu 参数放在 `--` 前；之后全部交给子进程。支持 npm、Git、pip、twine、cargo、registry-http，以及 mvn、dotnet、gem、composer、mix（后五类需要项目显式引用桥接变量）；接受其 `.exe`、`.cmd`、`.bat` 名称。

| 参数 | 用途 |
| --- | --- |
| `--provider <id>` | 必需，已有受管 Provider 的标识；可用 `HUFU_PROVIDER`。 |
| `--scope <@scope>` | npm 必需；可用 `HUFU_NPM_SCOPE`。 |
| `--upstream <https-base-url>` | Git 必需；可用 `HUFU_GIT_UPSTREAM`。URL 不得包含用户信息、查询或片段。 |
| `--allow-publish` | 显式开启 npm、PyPI、Cargo 发布转发；仍需服务端策略许可。 |
| `--allow-push` | 显式开启 Git/OCI 等受支持写入转发；仍需服务端策略许可。 |

示例（Provider、scope、仓库和权限都须由管理员事先配置）：

```text
hufu --server <host:port> exec --provider <npm-provider-id> --scope @team -- npm install @team/package
hufu --server <host:port> exec --provider <git-provider-id> --upstream https://git.example.com/ -- git clone https://git.example.com/team/repo.git
hufu --server <host:port> exec --provider <git-provider-id> --upstream https://git.example.com/ --allow-push -- git push
```

其他 registry 生态用同样的入口，`exec` 的后缀决定 driver：

```text
hufu --server <host:port> exec --provider <pypi-provider-id> -- pip index versions requests
hufu --server <host:port> exec --provider <cargo-provider-id> -- cargo search serde
hufu --server <host:port> serve --provider <oci-provider-id> --driver oci --json
```

其余 registry 生态按同一入口，`exec` 的子进程名决定 driver：

| 子进程 | driver | 桥接暴露的变量 |
| --- | --- | --- |
| `mvn` | `maven` | `HUFU_MAVEN_REPOSITORY` |
| `dotnet` | `nuget` | `HUFU_NUGET_SOURCE` |
| `gem` | `gems` | `HUFU_GEM_SOURCE` |
| `composer` | `composer` | `HUFU_COMPOSER_REPOSITORY` |
| `mix` | `hex` | `HUFU_HEX_REPO` |

这几类客户端没有统一可写的配置格式，Hufu 不生成猜测出来的配置文件：写错一份配置比不写更容易让原本可用的工具报错。它们通过上述变量得到桥接地址，能力令牌以路径段随 URL 传递。

NuGet 的 `HUFU_NUGET_SOURCE` 指向本地 v3 服务索引，只公布桥接的 flat-container 地址；上游镜像须提供 `/v3-flatcontainer/`。Composer 的 `HUFU_COMPOSER_REPOSITORY` 是仓库目录 URL，本地 `packages.json` 仅公布按包查询的 `p2` 模板，不列出私有包。两者索引均不转发，上游包请求仍需逐包授权。RubyGems 支持按包读取 compact info、gemspec 和归档，Hex 支持按包元数据及归档；全库索引以及在请求体内指定包的原生推送未开放。上述变量供项目配置或包装脚本引用，并不自动配置原生工具。

npm 使用临时 npmrc 与 `NPM_CONFIG_USERCONFIG`；genericgit 使用进程级 Git URL 改写和回环认证。pip 与 OCI 客户端无法发送自定义认证头，因此它们的能力令牌以**路径段**形式随 URL 传递（`/c/<capability>/p/<provider>/…`），不写入任何凭据文件，也不会出现在代理的密码字段里；cargo 走注册表配置，桥接会生成一份只含回环地址的临时 `CARGO_HOME`。临时配置只包含回环地址及进程生命周期内的能力令牌，不含上游 PAT；不会修改用户全局 `.npmrc`、`.gitconfig` 或 `~/.cargo`。子进程结束或中断后关闭桥接并清理临时文件。

`oci` driver 的桥接额外实现分发注册表的认证协议，因为 OCI 客户端不会发送自定义头，而是先探测再换票：

```text
GET /v2/     → 401 + WWW-Authenticate: Bearer realm="http://127.0.0.1:<port>/token"
GET /token   → 用能力令牌换取本地 Bearer（Expires-In 300）
GET /p/<provider>/v2/<repo>/manifests/<ref>   → 带 Bearer 转发
```

桥接只暴露自己的 realm，不暴露上游注册表的 token 服务。客户端拿到的是能力令牌，它只授权这座桥；上游 PAT 由服务端在转发时注入，客户端进程内不存在。`docker` 等客户端可通过临时 `DOCKER_CONFIG` 指向桥接，该配置文件只有回环地址与本桥能力令牌。

子进程 stdout/stderr 直接透传，**exec 没有包装层 `--json`**。子进程非零退出码会透传，中断映射为 130。客户端开启写入转发不会扩大服务端权限；`npm:publish`、`pypi:publish`、`cargo:publish`、`oci:push`、`git:push` 都需要显式授权。

## 模型文件下载

```bash
hufu model download --provider <id> --driver huggingface --repo org/model --file config.json --out model.json
hufu model download --public-direct --driver modelscope --repo google-bert/bert-base-chinese --file config.json --out config.json
```

默认使用经过设备授权和审计的虎符代理，上游令牌仅由服务端持有。仓库和文件路径必填；默认分支分别为 Hugging Face 的 `main` 和 ModelScope 的 `master`，可用 `--revision` 覆盖。输出文件从不覆盖，传输失败会清理未完成的文件。

`--public-direct` 是独立的匿名公有文件模式，不使用虎符设备身份或服务端带宽，也不会生成虎符服务端审计记录；不可与 `--provider` 同用，不自动回退代理。任何虎符受管资源或 Agent 受管任务均不得使用它，包括鉴权失败后的重试。私有、受限模型仍须使用经过授权的代理，不下发仓库令牌、会话或签名下载链接。

实机验收私有模型时，选择无匿名访问权限的测试仓库、固定到不可变提交，并从独立可信来源取文件字节数和 SHA-256。执行：

```bash
hufu model download --provider <id> --driver huggingface --repo <owner/model> \
  --revision <immutable-commit> --file <weights-file> --out <new-file> \
  --size <bytes> --sha256 <64-hex-digest>
```

改成 `--driver modelscope` 可验收对应平台。文件不经内存整包缓存，大小或摘要不匹配会报错并删除不完整产物；用错误摘要及未授权设备复测应失败。摘要是操作者提供的独立验收值，不以本次响应返回的摘要代替。公开样例通过不能证明私有实机验收通过。

## 动态凭据：lease

`vaultdyn` 类型的 Provider 通过 `lease` 子命令签发和撤销短期凭据。虎符不会把凭据打印到标准输出。可以将短期凭据写入显式指定的文件，或仅交给一个任务进程：

```text
hufu --server <host:port> lease issue  --provider <vaultdyn-id> --out ./db-cred.json
hufu --server <host:port> lease revoke --provider <vaultdyn-id> --credential <credential_id>
hufu --server <host:port> lease exec --provider <vaultdyn-id> -- psql -h db.example.com -d app
```

`lease exec` 需要同一角色的签发和撤销权限，只为指定子进程提供凭据，并在子进程退出、启动失败或中断时尝试同步撤销；不会启动隐式 shell，不创建凭据文件。数据库设置 `PGUSER` / `PGPASSWORD`；AWS STS 设置 `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`；通用适配器读取 `HUFU_LEASE_USERNAME`、`HUFU_LEASE_PASSWORD`、`HUFU_LEASE_TOKEN`，SSH 一次性密码适配器读取 `HUFU_SSH_OTP`（不会自动输入到 ssh）。只给可信的任务程序使用：子进程本身可以读取、继承或主动打印自己的环境。若虎符从未收到撤销请求（例如客户端突然断电或网络断开），上游短租期仍是最终上限；若撤销请求已收到但上游失败，服务端会保留并重试。

`--out` 指向的文件由工具创建为**仅当前用户可读**并当场校验权限（Windows 上通过
保护 DACL，而不是被忽略的 POSIX 模式位）。文件已存在时拒绝写入，避免覆盖另一个进程
正在使用的凭据。加 `--json` 仅改变指定凭据文件的 JSON 格式，标准输出仍是路径、到期时间和 ID 等非秘密元数据。

`lease issue` 只打印目标路径与到期时间。若 Vault 未返回 `lease_id`，服务端会**拒绝
签发**而不是下发一个收不回的凭据；这条限制来自 `active_credentials` 的约束，不是可
选项。撤销未获上游确认时保持 `revoke_pending` 并重试，命令会返回错误而不是报成功。

## GitHub App 短票：git-helper

```text
hufu git-helper [--allow-push] <get|store|erase>
```

这是供 Git credential helper 协议调用的入口，恰好接收一个动作；没有 `--json`。`--allow-push` 只可用于明确授权的写操作，仍需服务端 `git:push` 许可。Git 通过 stdin 提供 `protocol=https`、`host`、`path`，以空行结束。获得授权的 `get` 返回 `username=x-access-token` 与短期密码字段；让输出直接流向 Git，不打印、捕获、记录或持久化短票。

`store`、`erase` 是 no-op，不落盘、不连接服务端、不转交其它 helper。操作上限 30 秒，通用连接/控制超时默认仍为 15 秒。GitHub App 长效私钥只保留在服务端；签发的单仓库短票有期限并支持主动撤销。helper 的具体安装遵循运营者批准的 Git 配置。

## 补全与帮助

`hufu completion bash|fish|powershell|zsh` 生成对应 shell 的补全脚本；四者支持布尔参数 `--no-descriptions`，不输出 JSON。检查脚本后再决定是否加载，不要自动修改 shell profile。

使用 `hufu <command> --help` 或 `hufu help <command>` 查看某个节点，例如 `hufu trust add --help`。`connect`、`trust add`、`bind`、`status`、`serve`、`lease issue` 提供 `--json`，最后一个写入私有输出文件而不是标准输出；其他命令不可假设支持包装层 JSON。

## 策略拒绝的诊断

被服务端策略拒绝的请求以**普通 HTTP 响应**返回，而不是被包装成上游故障：

| 服务端判决 | 子进程看到 | 含义 |
| --- | --- | --- |
| 无匹配策略 / 权限不足 | `403`，响应体含 `NO_MATCHING_POLICY` 等机器可读原因 | 缺少显式授权，去控制台加规则 |
| 设备或上游已停用 | `403`，原因说明是哪一侧停用 | 先恢复设备/上游 |
| 全局熔断开启 | `503` | 管理员已开启熔断 |
| 上游真的失败 | `502` | 网络或上游问题，不是权限问题 |

这条区分很重要：以前越权写入会显示成 `502 Bad Gateway`，操作者会误以为 npm 官方故障。现在 `npm` 会打印 `403 Forbidden`，并在同一行给出原因码。

**受管资源禁止绕过鉴权。** Agent 使用虎符资源时，必须经过已授权的虎符代理、限定仓库的官方短票 helper 或受控租约；任何拒绝、路由异常或未授权状态均停手，不得换用直连、其他凭据、公共镜像、匿名模式、缓存或关闭校验。Skill 不是主机网络沙箱；如需防恶意进程绕开网关，还需平台侧网络和工具强制管控。
