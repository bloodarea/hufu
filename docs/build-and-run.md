# 构建与使用

本文件说明如何从源码构建 Hufu，以及构建产物怎么用。产品功能的完整说明见 [quickstart.md](quickstart.md)、[cli.md](cli.md)、[admin-console.md](admin-console.md) 与 [security.md](security.md)。

## 构建

```bash
sh scripts/build.sh
```

产物写入 `bin/<os>-<arch>/`（该目录已被 `.gitignore` 忽略，构建输出不会污染仓库）：

| 产物 | 用途 |
| --- | --- |
| `hufud` | 服务端，`-tags nogui` 纯 Go 构建，提供 Admin HTTPS 与业务 mTLS 隧道；`--web` 启动浏览器版控制台 |
| `hufu` | 跨平台 CLI：设备信任、绑定、受管命令执行、Git 凭据助手 |
| `hufud-desktop` | Windows 桌面版控制台（Wails v3 + WebView2 原生窗口与托盘），仅 Windows/amd64 |

交叉编译其他平台：

```bash
sh scripts/build.sh linux amd64
sh scripts/build.sh darwin arm64
```

非 Windows 平台不产出 `hufud-desktop`——桌面壳依赖 WebView2，只在 Windows 存在。服务端与 CLI 为纯 Go 构建（`CGO_ENABLED=0`），可在容器与无桌面环境运行。

## 首次运行

Hufu 使用环境变量配置密钥来源，首次启动前需要先在服务端本机创建管理员账号。

Linux / macOS：

```bash
# 1. 生成并保管一个 32 字节 KEK（生产请使用受保护的密钥文件源 HUFU_KEK_FILE）
export HUFU_KEK="$(head -c 32 /dev/urandom | base64)"

# 2. 创建首个管理员（密码由标准输入读取，不进入 shell 历史）
printf '你的管理员密码\n' | ./bin/linux-amd64/hufud admin init --username admin --data-dir ./data
```

Windows（PowerShell）：

```powershell
# 1. 生成 32 字节 KEK
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:HUFU_KEK = [Convert]::ToBase64String($bytes)

# 2. 创建首个管理员：把密码写入标准输入，命令会提示后读取
"你的管理员密码" | .\bin\windows-amd64\hufud.exe admin init --username admin --data-dir .\data
```

命令会打印一次 TOTP 种子，把它登记到认证器 App 后清除终端记录。

`admin init` 会拒绝在已有账号时执行，避免覆盖唯一管理员导致自锁。

## 启动服务

```bash
# 浏览器版：控制台通过 Admin HTTPS 提供
HUFU_DATA_DIR=./data ./bin/windows-amd64/hufud serve --web \
  --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9090

# Windows 桌面版：省略 --web 即打开原生窗口
HUFU_DATA_DIR=./data ./bin/windows-amd64/hufud-desktop serve \
  --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9090
```

启动日志会打印 Admin 与隧道的 SPKI 指纹。这两个指纹是设备信任的带外凭据：

```
hufud ready: SPKI=sha256:… admin_spki=sha256:… tunnel_spki=sha256:… admin=https://127.0.0.1:8443 tunnel=127.0.0.1:9090
```

随后在浏览器打开 `https://127.0.0.1:8443`，用管理员密码 + TOTP 登录。

## 接入一台设备

在客户端机器上：

```bash
# 固定隧道身份（指纹来自服务端启动日志的 tunnel_spki）
./bin/windows-amd64/hufu trust add --server <服务端地址:9090> --pin sha256:<tunnel_spki>

# 申请绑定，得到一个 8 位一次性短码
./bin/windows-amd64/hufu --server <服务端地址:9090> bind
```

回到服务端执行审批：

```bash
./bin/windows-amd64/hufud admin device approve <8位短码>
```

审批后客户端即可连接：

```bash
./bin/windows-amd64/hufu --server <服务端地址:9090> status --connect
```

## 使用受管资源

审批只建立设备身份，**授权访问仍需在控制台配置上游 Provider 与策略**（默认拒绝，没有策略即为拒绝）。

配置完成后：

```bash
# npm 受管包：桥接仅接管 <scope>/ 开头的包
./bin/windows-amd64/hufu exec --provider <provider-id> --scope @yourscope -- npm view @yourscope/pkg version

# Git 受管仓库：重写 URL 到受管上游
./bin/windows-amd64/hufu exec --provider <provider-id> --upstream https://git.example.com/ -- git clone https://git.example.com/team/repo.git

# GitHub App 短票直连
git config --global credential.helper 'hufu git-helper'   # 需 hufu 在 PATH 中
```

`hufu exec` 只接受 `npm` 与 `git`，其他命令会被拒绝。

## 验证构建

```bash
go test ./...                    # 单元与集成测试
sh scripts/check.sh              # 安全与规范守门
node scripts/e2e/run-all.mjs     # 真实二进制端到端复验（三套件）
```

端到端复验会自行构建所需的全部二进制并在隔离目录中运行，不会修改 `bin/` 里的发布产物。
