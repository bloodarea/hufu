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

# 生成 KEK（生产环境请改用 HUFU_KEK_FILE）
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:HUFU_KEK = [Convert]::ToBase64String($bytes)

# 启动：无需任何初始化命令，窗口直接进入已登录的控制台
.\bin\windows-amd64\hufud-desktop.exe serve --data-dir .\data
```

首次启动会自动生成管理员密码与 TOTP 种子（均以 KEK 加密保存），**默认不启用密码登录**。密码可在「系统设置」查看，也可在那里开启「需要密码登录」。

接着在概览页：

1. 复制**接入码**，在客户端机器执行 `hufu connect <接入码>`；
2. 或在同一台机器上直接点**「本机接入」**，由桌面调用 CLI 完成；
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

## 2. 生成并保护 KEK

文件型 KEK 必须是 **32 字节原始随机数据**，不是十六进制文本或 Base64 文本。下面在用户目录新建独立的服务端数据目录和 KEK；不要覆盖已有 KEK。

```powershell
$serverDir = Join-Path $env:LOCALAPPDATA 'HufuServer'
New-Item -ItemType Directory -Force $serverDir | Out-Null
$kekPath = Join-Path $serverDir 'kek-v1.bin'
$key = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($key)
    $file = [IO.File]::Open($kekPath, [IO.FileMode]::CreateNew)
    try { $file.Write($key, 0, $key.Length) } finally { $file.Dispose() }
} finally {
    [Array]::Clear($key, 0, $key.Length)
    $rng.Dispose()
}
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $serverDir /inheritance:r /grant:r "${account}:(OI)(CI)F"
$env:HUFU_DATA_DIR = $serverDir
$env:HUFU_KEK_FILE = $kekPath
```

确认 `icacls` 成功后继续；按实际服务账户调整 ACL。KEK 不应提交到仓库、写入日志或发送到客户端。安全备份 KEK 与数据库，分别控制访问。丢失 KEK 后无法解密其保护的数据。服务端优先读取 `HUFU_KEK_FILE`；未设置文件源或开发环境源时会从 TTY 读取口令并用 Argon2id 派生 KEK。

## 3. 启动服务端

```powershell
.\bin\windows-amd64\hufud.exe serve --web --data-dir $serverDir --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

此例把业务隧道限制在本机以便首次试用。默认 Admin 地址为 `127.0.0.1:8443`，默认业务隧道监听地址为 `:443`；远程设备使用服务端可达的隧道地址，并由运营者配置网络访问。Admin 保持回环监听。

首次运行会初始化 SQLite 数据库及服务端证书。启动信息包含 `admin_spki`、`tunnel_spki`、Admin URL 和隧道地址。

**Admin SPKI 与 tunnel SPKI 是两个不同指纹，对应不同密钥。** `admin_spki`（启动日志的兼容字段 `SPKI` 也指它）用于核对 Admin HTTPS 证书；`tunnel_spki` 才是 `hufu trust add --pin` 需要的业务隧道指纹。请通过可信的带外渠道取得完整指纹，不能互换、不能在连接失败后盲目接受新指纹。

## 4. 创建首个管理员账号（仅浏览器版）

桌面版不需要这一步——它会自动建号。浏览器版（`hufud serve --web`）没有原生窗口，必须在服务端本机创建首个管理员：

```bash
hufud admin init --username admin
```

命令会提示输入管理员密码（只从标准输入读取，不进 shell 历史与进程列表），创建成功后打印一次 TOTP 种子：

```
created administrator "admin"
TOTP seed (登记到认证器后立即清除终端记录): FT7D45ATUHE2XFNBFZYYOLBEL25IOQYD
```

把该种子登记到认证器 App（6 位动态码、30 秒周期），然后启动服务并登录控制台。密码与种子都不会写入日志；种子只显示一次，请当场登记并清除终端记录。

如果数据库已存在管理员账号，命令会拒绝执行且不做任何修改，避免覆盖唯一管理员导致自锁。

**当前版本不支持在线修改管理员密码**：控制台的「更新管理员密码」入口会明确提示未启用，不提交任何请求。需要更换密码时，删除数据目录下的数据库后重新执行 `hufud admin init`（会同时重建 TOTP 种子）。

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

打开 `https://127.0.0.1:8443`，核对 Admin 证书/SPKI 后，使用预置账号的密码与 TOTP 登录。在控制台创建已支持的 Provider，并为设备显式授予资源与操作；没有策略时一律拒绝。步骤见 [控制台说明](admin-console.md)。

客户端可检查连接：

```powershell
.\bin\windows-amd64\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 status --connect --json
```

请检查 JSON 中的 `connection`，不要仅依赖退出码。连接成功也不代表拥有仓库或包权限。随后按 [CLI 说明](cli.md) 运行受控 npm/Git 工作流；更多安全要求见 [安全说明](security.md)。
