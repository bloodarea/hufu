# Hufu（虎符）

[English](README.md) | 中文文档

> **合符验真，见符不见玺**

Hufu 是面向个人开发者和小型团队的自托管凭据网关。上游长效凭据留在服务端，经过审批的独立设备按明确的资源与操作策略访问受管 npm 包和 Git 仓库。

> **项目状态：v0.1 已可运行。** 已交付 `hufud` 服务端、Windows 桌面壳、`hufu` CLI 与共享管理控制台。Windows 已完成实机验证；无头构建已通过 Windows、Linux、macOS 交叉编译，交叉编译不等于各平台实机验证。首次控制台登录需要预置包含密码哈希及加密 TOTP 种子的 Admin 账号，详见[预置要求](docs/quickstart.md#4-admin-首账号使用前提)。

## 已提供的能力

- **设备身份与接入**：Ed25519 身份、OS keyring、挑战签名、8 位限时 Device Flow 短码与人工审批。安全存储不可用时明确拒绝，绝不静默退化为明文文件。
- **最小权限与默认拒绝**：设备审批与资源授权独立；npm install/publish、Git pull/push 分别显式授权。
- **三种上游适配**：npm Scope 代理（`registry`）、generic Git PAT 代理（`genericgit`）、GitHub App 单仓库短票直连（`githubapp`）。
- **传输与静态保护**：TLS 1.3 Admin HTTPS、mTLS + ALPN `hufu/1` 业务隧道、yamux Control/Proxy 双平面、带外 SPKI 固定及 Provider 逐行 DEK/KEK 信封加密。
- **客户端与 Agent**：`trust add`、`bind`、`exec`、`git-helper`、`status` 和可分发的 [Agent Skill](agent-skill/README.md)。`trust add`、`bind`、`status` 支持 JSON 输出。
- **管理与运维**：五视图明暗控制台、CSRF、高危操作密码复核、凭据只写不回显、append-only 审计、SSE 实时事件、设备撤销与全局紧急熔断。

## 快速上手

以下使用 Windows PowerShell，从仓库根目录执行。准备 Go 1.27.3，按业务需要安装 Git/npm；Windows 桌面模式另需 WebView2 Runtime。

### 构建并生成受保护的 KEK

```powershell
# 一条命令构建全部产物，输出到 bin/<os>-<arch>/（该目录不纳入版本库）
sh scripts/build.sh

.\bin\windows-amd64\hufu.exe --version
```

构建产物与服务端、CLI、桌面版各自的启动方式见 [构建与使用](docs/build-and-run.md)。

### 桌面版最短路径（推荐）

桌面版把服务端内置在同一进程里，**首次启动自动创建管理员**，无需任何初始化命令：

```powershell
# 生成 KEK（生产环境请改用 HUFU_KEK_FILE）
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:HUFU_KEK = [Convert]::ToBase64String($bytes)

# 启动：窗口直接进入已登录的控制台
.\bin\windows-amd64\hufud-desktop.exe serve --data-dir .\data
```

自动生成的密码与 TOTP 种子均以 KEK 加密保存，默认不启用密码登录；密码可在「系统设置」查看，也可在那里开启「需要密码登录」。

概览页显示**接入码**，客户端执行 `hufu connect <接入码>` 一条命令即可申请绑定；同机场景可直接点「本机接入」由桌面调用 CLI 完成。

### 浏览器版：显式创建管理员

无桌面外壳时不会自动建号，需在服务端本机执行：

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

KEK 文件是 **32 字节原始随机数据**，不是十六进制或 Base64 文本。不要覆盖已有 KEK；确认 ACL 命令成功，并单独安全备份。不要提交到仓库或发送给客户端。

### 启动服务端

```powershell
.\bin\windows-amd64\hufud.exe serve --web --data-dir $serverDir --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

示例把两个端点都限制在本机。实际默认值为 Admin `127.0.0.1:8443`、业务隧道 `:443`。首次启动会初始化数据库与持久化证书。需要原生 Windows 桌面壳时，构建 `go build -o hufud-desktop.exe ./cmd/hufud`，使用同样的环境及监听参数运行 `hufud-desktop.exe serve`。

**Admin SPKI 与 tunnel SPKI 是两个不同指纹。** 启动日志的 `admin_spki`（以及兼容字段 `SPKI`）对应 Admin HTTPS；只有 `tunnel_spki` 能用于 `hufu trust add`。必须从可信带外渠道核对完整指纹。

### 接入设备与审批

一条命令完成「固定指纹 → 申请绑定」。接入码由服务端控制台概览页显示（形如 `HU1-044K2-…`），是带外信任根，不经网络传输：

```powershell
$clientDir = Join-Path $env:LOCALAPPDATA 'HufuClient'
.\bin\windows-amd64\hufu.exe --data-dir $clientDir connect HU1-044K2-CHQ5R-...
```

需要分开执行时，等价的旧命令仍然可用：

```powershell
.\bin\windows-amd64\hufu.exe --data-dir $clientDir trust add --server 127.0.0.1:9443 --pin 'sha256:<tunnel-spki-hex>'
.\bin\windows-amd64\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 bind
```

服务端第二个终端设置同样的数据目录与 KEK 环境，使用客户端返回的短码在 300 秒内审批：

```powershell
$env:HUFU_DATA_DIR = Join-Path $env:LOCALAPPDATA 'HufuServer'
$env:HUFU_KEK_FILE = Join-Path $env:HUFU_DATA_DIR 'kek-v1.bin'
.\bin\windows-amd64\hufud.exe admin device list
.\bin\windows-amd64\hufud.exe admin device approve <8-digit-code>
```

尖括号中的内容须替换，不能原样执行。审批使设备 active，但新增 **0 条资源策略**——默认拒绝，必须显式授权才能访问资源。桌面版首次启动会自动建号并进入控制台；浏览器版则需运营者按[快速上手](docs/quickstart.md)预置 Argon2id 密码哈希及 KEK 加密的 TOTP 三件套。随后在控制台创建受支持的 Provider，为设备显式授权资源及操作。

```powershell
.\bin\windows-amd64\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 status --connect --json
```

应读取 `connection` 字段；仅退出 0 不代表连接或资源权限可用。受管 npm/Git 运行示例见 [CLI 说明](docs/cli.md)。

## 文档

- [构建与使用](docs/build-and-run.md)
- [快速上手与 Admin 账号预置](docs/quickstart.md)
- [CLI 说明](docs/cli.md)及[机器校验的命令合约](agent-skill/cli-contract.tsv)
- [管理控制台](docs/admin-console.md)
- [安全模型与运维要求](docs/security.md)

公开文档描述已实现行为，开发过程材料单独存放于已 gitignore 的 `docs/internal/`。

## 仓库结构

| 路径 | 用途 |
| --- | --- |
| `cmd/hufud`、`cmd/hufu` | 服务端与客户端入口 |
| `internal/` | 身份、隧道、授权、上游适配、代理、审计、Admin、运行时及桌面实现 |
| `migrations/` | 嵌入式 SQLite schema |
| `web/` | 共享且嵌入服务端的管理控制台 |
| `agent-skill/` | 可分发 CLI Skill 与命令合约 |
| `scripts/` | 安全守门与验证工具 |
| `docs/` | 公开使用文档 |

## 许可证

待定
