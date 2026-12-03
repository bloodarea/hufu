# Hufu v0.1 快速上手

Hufu 将上游长效凭据保留在服务端，为独立设备提供经审批、按资源和操作授权的访问。

有两条路子：

- **Windows 桌面版（推荐）**：服务端内置在桌面进程里，首次启动自动建号，界面里就能完成接入与授权。见 [§0 桌面版最短路径](#0-桌面版最短路径)。
- **浏览器版 / 无桌面环境**：需要先用命令创建管理员，再按 §1 起的步骤操作。

以下命令使用 Windows PowerShell，从仓库根目录执行。

## 0. 桌面版最短路径

如果只需要 Windows 桌面版，走这一段就够了：

```powershell
# 构建（产物在 bin/windows-amd64/）
sh scripts/build.sh

# 启动：无需任何初始化命令，窗口直接进入已登录的控制台
.\bin\windows-amd64\hufud-desktop.exe serve --data-dir .\data
```

首次启动会在数据目录内自动生成受保护的 KEK；只有在自己托管密钥时才需要设置 `HUFU_KEK_FILE`（见 §2）。

首次启动会自动生成管理员密码与 TOTP 种子（均以 KEK 加密保存），**默认不启用密码登录**。密码可在「系统设置」查看，也可在那里开启「需要密码登录」。

接着在概览页：

1. 复制**接入码**，在客户端机器执行 `hufu connect <接入码>`；也可以直接扫概览页上的二维码；
2. 或在同一台机器上直接点**「本机接入」**：桌面会调用随包的 CLI 完成 `connect`，并把服务端签发的一次性审批短码显示在窗口里、自动填入「设备」页的审批表单；
3. 在「设备」页批准该请求；
4. 在「上游与授权」页添加 Provider 与策略（默认拒绝，必须显式授权）。

如果桌面找不到 CLI，概览页的「选择 CLI 路径」可手动指定。

## 1. 构建

准备 Go 1.27.3；使用 Git/npm 业务时，还需安装相应工具。Windows 桌面模式需要 WebView2 Runtime。

```powershell
# 一条命令构建全部产物，输出到 bin/<os>-<arch>/（该目录不纳入版本库）
sh scripts/build.sh

.\bin\windows-amd64\hufu.exe --version
```

客户端版本输出构建时的提交标识（未打标签时为 `v0.1.0`）。`scripts/build.sh` 同时产出 Windows 原生桌面壳 `hufud-desktop`，以不带 `--web` 的 `serve` 启动；无头版本使用下文命令。

## 2. 密钥材料与数据目录

服务端首次启动会在数据目录内自动生成受保护的 KEK 文件（Windows 使用当前用户专属 DACL，POSIX 使用 0600 且校验属主）；日志只报告来源类别，不打印任何密钥字节。浏览器版的首个管理员也不需要预置 Argon2id 哈希——见 §4 的一次性引导。

```powershell
$serverDir = Join-Path $env:LOCALAPPDATA 'HufuServer'
New-Item -ItemType Directory -Force $serverDir | Out-Null
$env:HUFU_DATA_DIR = $serverDir
```

该数据目录同时保存上游凭据信封与管理员的加密副本，应作为密钥材料单独备份并限制访问；丢失后无法解密其保护的数据。

需要自己管理密钥材料时（例如集中式 KMS 托管、或要求数据目录与密钥分离），仍可显式设置 `HUFU_KEK_FILE` 指向 32 字节原始随机数据文件，并确保只有服务账户可读写。不要覆盖已有 KEK，不要提交到仓库、写入日志或发送到客户端。

## 3. 启动服务端

```powershell
.\bin\windows-amd64\hufud.exe serve --web --data-dir $serverDir --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

此例把业务隧道限制在本机以便首次试用。默认 Admin 地址为 `127.0.0.1:8443`，默认业务隧道监听地址为 `:9443`（非特权端口）；远程设备使用服务端可达的隧道地址，并由运营者配置网络访问。Admin 保持回环监听。

首次运行会初始化 SQLite 数据库及服务端证书。启动信息包含 `admin_spki`、`tunnel_spki`、Admin URL 和隧道地址。

**Admin SPKI 与 tunnel SPKI 是两个不同指纹，对应不同密钥。** `admin_spki`（启动日志的兼容字段 `SPKI` 也指它）用于核对 Admin HTTPS 证书；`tunnel_spki` 才是 `hufu trust add --pin` 需要的业务隧道指纹。请通过可信的带外渠道取得完整指纹，不能互换、不能在连接失败后盲目接受新指纹。

## 4. 创建首个管理员账号（仅浏览器版）

桌面版不需要这一步——它会自动建号。浏览器版（`hufud serve --web`）没有原生窗口，首个管理员通过**一次性本机引导**创建，不在终端里粘贴密码，也不由服务端生成 TOTP 种子：

1. 在本机另一个终端、用同一个数据目录执行：

   ```bash
   hufud bootstrap --data-dir "$serverDir"
   ```

   命令打印一个 10 分钟内有效的一次性引导码，并写入数据目录内 owner-only 权限的文件；服务日志只提示该命令，不打印引导码。

2. 打开 `https://127.0.0.1:8443`。全新部署且来自本机时，控制台直接进入「初始化管理员」页；否则仍显示登录表单。
3. 在页面填入引导码与管理员密码。**TOTP 密钥由浏览器本地生成并预填**，请当场复制进认证器（6 位动态码、30 秒周期）。
4. 提交后账号创建、引导码立即销毁；页面转入登录表单，用密码 + TOTP 登录。

远程访客、非本机来源、未执行 `hufud bootstrap` 或引导码错误都只会得到拒绝，不会被授予管理员。引导码被拒（例如密码或种子格式不对）不会清除账号状态，可以修正后重试；只有成功建号才会销毁它。

也可以使用命令行等价入口 `hufud admin init --username admin`（要求输入密码并打印一次 TOTP 种子），它创建的账号默认开启密码登录。

**更换密码与 TOTP**：控制台「设置 → 安全」提供「更新管理员密码」与「轮换 TOTP 绑定」，两者都要求最近五分钟内完成过一次密码复核，并且都会把该账号此前签发的会话全部作废，因此保存后需要用新的凭据重新登录。密码更新会同步刷新那份可回收的加密副本；TOTP 轮换需要你先在认证器里新建条目，再把该条目显示的 Base32 密钥填进弹窗（服务端接受分组、小写与补位写法，只保存加密后的种子，不回显）。细节见[控制台说明](admin-console.md#管理员认证轮换)。

只有在连数据库和 KEK 都无法使用时，才需要删除数据目录下的数据库并重新执行 `hufud admin init`（`admin init` 会同时重建 TOTP 种子，且拒绝覆盖已存在的账号）。

## 5. 接入设备

一条命令完成固定指纹与申请绑定。**接入码**由服务端控制台概览页显示，或由本机管理员抄录；它是带外信任根，不经网络传输。

```powershell
$clientDir = Join-Path $env:LOCALAPPDATA 'HufuClient'
.\bin\windows-amd64\hufu.exe --data-dir $clientDir connect HU1-044K2-CHQ5R-...
```

如果需要分开执行，等价的旧命令仍然可用：

```powershell
.\bin\windows-amd64\hufu.exe --data-dir $clientDir trust add --server 127.0.0.1:9443 --pin 'sha256:<tunnel-spki-hex>'
.\bin\windows-amd64\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 bind
```

客户端通过 OS keyring 保存 Ed25519 身份；安全存储不可用时会明确失败，不会静默写明文私钥。`bind` 返回 8 位短码及 pending 状态，默认 300 秒内有效。记录短码，通过可信渠道交给服务端管理员。

## 6. 本机审批与资源授权

在服务端的第二个终端重新设置与运行中服务相同的环境，审批客户端显示的实际短码：

```powershell
$env:HUFU_DATA_DIR = Join-Path $env:LOCALAPPDATA 'HufuServer'
$env:HUFU_KEK_FILE = Join-Path $env:HUFU_DATA_DIR 'kek-v1.bin'
.\bin\windows-amd64\hufud.exe admin device list
.\bin\windows-amd64\hufud.exe admin device approve <8-digit-code>
# 拒绝请求时使用：.\bin\windows-amd64\hufud.exe admin device reject <8-digit-code>
```

尖括号代表需替换的值，不要原样执行。短码过期后由客户端重新 `bind`。审批只把设备变为 active，**不会创建任何资源策略**。

打开 `https://127.0.0.1:8443`，核对 Admin 证书/SPKI 后，使用刚设置的管理员密码与 TOTP 登录。在控制台创建已支持的 Provider，并为设备显式授予资源与操作；没有策略时一律拒绝。步骤见 [控制台说明](admin-console.md)。

客户端可检查连接：

```powershell
.\bin\windows-amd64\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 status --connect --json
```

请检查 JSON 中的 `connection`，不要仅依赖退出码。连接成功也不代表拥有仓库或包权限。随后按 [CLI 说明](cli.md) 运行受控 npm/Git 工作流；更多安全要求见 [安全说明](security.md)。
