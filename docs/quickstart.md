# Hufu v0.1 快速上手

Hufu 将上游长效凭据保留在服务端，为独立设备提供经审批、按资源和操作授权的访问。当前入口为 `hufud` 服务端与 `hufu` 客户端。以下命令使用 Windows PowerShell，从仓库根目录执行；使用两个终端分别运行服务端和客户端。

## 1. 构建

准备 Go 1.27.3；使用 Git/npm 业务时，还需安装相应工具。Windows 桌面模式需要 WebView2 Runtime。

```powershell
go build -tags nogui -o hufud.exe ./cmd/hufud
go build -o hufu.exe ./cmd/hufu
.\hufu.exe --version
```

客户端版本输出 `v0.1.0`。需要 Windows 原生桌面壳时，另行执行 `go build -o hufud-desktop.exe ./cmd/hufud`，以不带 `--web` 的 `serve` 启动；无头版本使用下文命令。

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
.\hufud.exe serve --web --data-dir $serverDir --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

此例把业务隧道限制在本机以便首次试用。默认 Admin 地址为 `127.0.0.1:8443`，默认业务隧道监听地址为 `:443`；远程设备使用服务端可达的隧道地址，并由运营者配置网络访问。Admin 保持回环监听。

首次运行会初始化 SQLite 数据库及服务端证书。启动信息包含 `admin_spki`、`tunnel_spki`、Admin URL 和隧道地址。

**Admin SPKI 与 tunnel SPKI 是两个不同指纹，对应不同密钥。** `admin_spki`（启动日志的兼容字段 `SPKI` 也指它）用于核对 Admin HTTPS 证书；`tunnel_spki` 才是 `hufu trust add --pin` 需要的业务隧道指纹。请通过可信的带外渠道取得完整指纹，不能互换、不能在连接失败后盲目接受新指纹。

## 4. Admin 首账号使用前提

**首次使用控制台需要一个已预置的 Admin 账号。** 当前发行版的服务命令只提供 `serve` 与 `admin device list/approve/reject`；没有首账号创建向导或 setup 子命令。未预置账号时，可以继续下文的本机 CLI 设备审批，但不能登录控制台配置 Provider 与策略。

当前可行的预置方式是：先启动一次初始化数据目录，再停止服务，由具有数据库与 KEK 本机访问权限的运营者通过可信的本地预置程序向 `admin_auth` 表插入账号。以下是现有存储格式，供预置程序使用：

1. 生成随机账号 ID；用户名用于后续 TOTP 的 AAD，必须完全一致。
2. 使用 `internal/admin.HashPassword` 所采用的 Argon2id PHC 格式生成密码哈希（`$argon2id$v=19$m=65536,t=3,p=2$<无填充Base64盐>$<无填充Base64哈希>`，随机盐至少 16 字节，哈希 32 字节）。密码从受保护输入读取，不放在命令行或 SQL 字面量中。
3. 为认证器生成随机 Base32 TOTP 种子，安全登记到管理员的认证器。当前登录要求六位 SHA-1 TOTP，周期 30 秒，容差前后各一个周期。
4. 用对应版本的 32 字节 KEK 直接执行 AES-256-GCM 加密 TOTP 种子的 UTF-8 文本：每次新建随机 12 字节 nonce，AAD 为 `hufu/v1|admin_auth|<username>|admin|totp|kek_v1`（版本须与实际 KEK 一致）。`totp_secret_ciphertext` 存密文及 GCM 标签，`totp_nonce` 单独存 nonce；这部分是 Admin TOTP 的存储格式，不是 Provider 的 DEK 信封格式。
5. 用绑定参数执行下列 INSERT；密文与 nonce 必须绑定为 BLOB，`updated_at` 为 Unix 毫秒，首次 `locked_until=0`，未配置 Passkey 时为 NULL。保存并重启原服务配置。仅写 `password_hash` 而不写有效的加密 TOTP 无法完成登录。

```sql
INSERT INTO admin_auth (
    id, username, password_hash,
    totp_secret_ciphertext, totp_nonce, totp_kek_version,
    passkey_cred_json, locked_until, updated_at
) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?);
```

这是需要本机权限的部署操作，不是公开注册接口。不要在工单、控制台输出、历史命令或版本库中保留密码、TOTP 种子、KEK、数据库转储；预置后立即清理内存及临时材料。

## 5. 固定隧道信任并申请绑定

在客户端终端使用独立数据目录；不要与本机服务端共享身份目录。把示例值替换为可信渠道得到的实际 `tunnel_spki`。

```powershell
$clientDir = Join-Path $env:LOCALAPPDATA 'HufuClient'
.\hufu.exe --data-dir $clientDir trust add --server 127.0.0.1:9443 --pin 'sha256:<tunnel-spki-hex>'
.\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 bind
```

客户端通过 OS keyring 保存 Ed25519 身份；安全存储不可用时会明确失败，不会静默写明文私钥。`bind` 返回 8 位短码及 pending 状态，默认 300 秒内有效。记录短码，通过可信渠道交给服务端管理员。

## 6. 本机审批与资源授权

在服务端的第二个终端重新设置与运行中服务相同的环境，审批客户端显示的实际短码：

```powershell
$env:HUFU_DATA_DIR = Join-Path $env:LOCALAPPDATA 'HufuServer'
$env:HUFU_KEK_FILE = Join-Path $env:HUFU_DATA_DIR 'kek-v1.bin'
.\hufud.exe admin device list
.\hufud.exe admin device approve <8-digit-code>
# 拒绝请求时使用：.\hufud.exe admin device reject <8-digit-code>
```

尖括号代表需替换的值，不要原样执行。短码过期后由客户端重新 `bind`。审批只把设备变为 active，**不会创建任何资源策略**。

打开 `https://127.0.0.1:8443`，核对 Admin 证书/SPKI 后，使用预置账号的密码与 TOTP 登录。在控制台创建已支持的 Provider，并为设备显式授予资源与操作；没有策略时一律拒绝。步骤见 [控制台说明](admin-console.md)。

客户端可检查连接：

```powershell
.\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 status --connect --json
```

请检查 JSON 中的 `connection`，不要仅依赖退出码。连接成功也不代表拥有仓库或包权限。随后按 [CLI 说明](cli.md) 运行受控 npm/Git 工作流；更多安全要求见 [安全说明](security.md)。
