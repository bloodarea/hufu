# 构建与使用

本文件说明如何构建 Hufu，以及构建产物怎么用。产品功能的完整说明见 [quickstart.md](quickstart.md)、[cli.md](cli.md)、[admin-console.md](admin-console.md) 与 [security.md](security.md)。

## 构建

```bash
sh scripts/build.sh
```

产物写入 `bin/<os>-<arch>/`（该目录已被 `.gitignore` 忽略，构建输出不会污染仓库）：

| 产物 | 用途 |
| --- | --- |
| `hufud-desktop` | **Windows 桌面版**：服务端与界面在同一个进程内，启动即用 |
| `hufu` | 跨平台 CLI：设备接入、受管命令执行、Git 凭据助手 |
| `hufud` | 服务端（`-tags nogui`，纯 Go）：供无桌面环境的浏览器版使用 |

交叉编译其他平台：

```bash
sh scripts/build.sh linux amd64
sh scripts/build.sh darwin arm64
```

只有 Windows x64 构建会产出 `hufud-desktop.exe`。`hufud` 与 `hufu` 为纯 Go 构建（`CGO_ENABLED=0`），可在容器与无桌面环境运行。

## 桌面版开箱即用

解压 Windows x64 发布包后双击 `hufud-desktop.exe`。从源码构建时，双击 `bin/windows-amd64/` 下的同名文件。桌面版需要 Microsoft Edge WebView2 Runtime，并在同一进程内启动服务端。默认直接进入已登录的控制台。首次启动时会自动配置管理员账号。

- 自动生成一个随机管理员密码与一个 TOTP 种子，两者都以 KEK 加密存放
- **默认不启用密码登录**，所以打开即进入控制台
- 管理员登录密钥可在「系统设置 → 登录与安全」查看。二步验证默认关闭；开启后，桌面也会使用登录密钥和动态码

默认数据目录是 `%APPDATA%\hufu`。首次启动时，Hufu 在该目录下自动生成受当前用户权限保护的 KEK 文件。可通过 `HUFU_DATA_DIR` 或 `--data-dir` 指定其他目录。需要自己托管密钥时，设置 `HUFU_KEK_FILE` 指向只允许服务账户读取的 32 字节原始随机数据文件。

启动失败时，先查看 Windows 提示框。若端口被占用，请关闭此前的 Hufu 实例或检查默认端口 `8443` 与 `9443`。也可以在程序目录下用 PowerShell 运行 `.\hufud-desktop.exe serve 2>&1 | Out-Host` 查看错误详情。

## 浏览器版：需先创建管理员

运行服务并将管理台绑定在本机：

```bash
HUFU_DATA_DIR=./data ./bin/windows-amd64/hufud serve --web \
  --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

在服务器本机打开 `https://127.0.0.1:8443`，首次自动创建管理员并进入工作台。请在「系统设置 → 登录与安全」保存初始登录密钥。后续浏览器登录需要登录密钥，二步验证默认关闭。远程来源或已有账号不会触发自动创建。

也可以在服务器本机运行 `hufud admin init --username admin` 预先创建管理员：默认只读入管理员密码；加 `--require-totp` 才打印一次验证器设置密钥，并要求从首次登录开始填写动态码。以上流程均不覆盖现有账号。

### 安全边界：浏览器版永不免登录

桌面免登录依赖「构建里链接了原生桌面壳」这一事实。`hufud`（`-tags nogui`）不含桌面壳，所以：

- 即使**省略 `--web`**，它也不会自动建号，也不会签发免登录会话
- 未登录访问 `/api/v1/overview` 与 `/api/v1/settings` 一律返回 `401`

原因很直接：无头构建会把控制台提供给任何能连上该端口的人，若继承免登录就等于把管理员权限公开。

## 接入一台设备：一条命令

控制台概览页会显示一个**接入码**（形如 `HU1-044K2-…`）和可直接复制的命令。在客户端机器上执行：

```bash
hufu connect HU1-044K2-CHQ5R-...
```

一条命令即完成「固定服务器指纹 → 申请绑定」，并输出 8 位审批码与下一步指引。

接入码是**带外信任根**：它由服务端本地界面显示、由人抄录或扫码，不经网络传输。抄错的字符会被 Crockford base32 别名与 CRC 校验拦下。

随后在服务端批准（审批必须人工，不会自动通过）：

```bash
hufud admin device approve <8位审批码>
```

或在控制台的「设备」页点审批。批准后客户端即可连接：

```bash
hufu status --server <地址:端口> --connect
```

### 同机一键接入

如果 CLI 与桌面版在同一台机器上，不必开终端：概览页的**「本机接入」**按钮会由桌面进程直接调用 CLI 完成上述两步，结果显示在窗口里。

桌面按以下顺序寻找 CLI：

1. 环境变量 `HUFU_CLI_PATH` 指定的文件
2. 操作员在「选择 CLI 路径」中显式指定的文件（保存在 `meta_config.desktop.cli_path`）
3. 桌面程序同目录的 `hufu.exe`
4. 常见安装位置：`%LOCALAPPDATA%\Programs\hufu`、`%LOCALAPPDATA%\hufu`、`%ProgramFiles%\hufu`
5. `PATH`

**环境变量优先于界面保存的选择**：环境变量描述的是这台机器如何被部署，而保存值只是本机偏好；固定了路径的部署应当以它为准。

`HUFU_CLI_PATH` 必须是**绝对路径**：相对路径会随桌面启动时的工作目录变化解析，正好破坏了固定路径想要的可复现性。

`HUFU_CLI_PATH` 一旦设置就必须有效。若它指向的文件不可用，桌面会报错并列出该设置，而**不会静默回退**——否则一次配置错误会在不知情的情况下运行另一个程序：

```powershell
$env:HUFU_CLI_PATH = "C:\Program Files\hufu\hufu.exe"
.\bin\windows-amd64\hufud-desktop.exe serve --data-dir .\data
```

都找不到时，按钮会报告已搜索的位置，并提示改用「选择 CLI 路径」或手动复制接入码。

被选中的可执行文件必须通过校验：普通文件（不跟随符号链接）、文件名必须是 `hufu.exe`/`hufu`、路径不含 NUL/CR/LF 且首尾无空白。子进程环境会剥离 `HUFU_KEK`、身份口令与数据目录——客户端进程不该持有服务端密钥。

## 使用受管资源

审批只建立设备身份，**授权访问仍需在控制台配置上游 Provider 与策略**（默认拒绝，没有策略即为拒绝）。

配置完成后：

```bash
# npm 受管包：桥接只接管 <scope>/ 开头的包
hufu exec --provider <provider-id> --scope @yourscope -- npm view @yourscope/pkg version

# Git 受管仓库：重写 URL 到受管上游
hufu exec --provider <provider-id> --upstream https://git.example.com/ -- git clone https://git.example.com/team/repo.git

# GitHub App 短票直连
git config --global credential.helper 'hufu git-helper'
```

`hufu exec` 只接受 `npm` 与 `git`。

## 验证构建

```bash
go test ./...                    # 单元与集成测试
sh scripts/check.sh              # 安全与规范守门
node scripts/e2e/run-all.mjs     # 真实二进制端到端复验（三套件）
```

端到端复验会自行构建所需二进制并在隔离目录中运行，不修改 `bin/` 里的发布产物。
