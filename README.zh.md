<p align="center">
  <img src="docs/assets/readme-banner.jpg"
       alt="虎符 — 一枚分为两半的青铜虎符，连接开发者工作站与凭据服务端"
       width="100%">
</p>

<h1 align="center">虎符（Hufu）</h1>

<p align="center">自托管凭据网关：上游长效凭据留在服务端，经审批的设备按明确的资源与操作策略访问受管软件包与 Git 仓库。</p>

<p align="center"><a href="README.md">English</a></p>

<p align="center">
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.27.3-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27.3"></a>
  <a href="https://www.sqlite.org/"><img src="https://img.shields.io/badge/SQLite-embedded-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite"></a>
  <a href="https://github.com/bloodarea/hufu/releases"><img src="https://img.shields.io/github/v/release/bloodarea/hufu?style=flat-square" alt="最新发布"></a>
</p>

## 这是什么？

虎符是面向个人开发者和小型团队的自托管凭据网关。上游长效令牌、密钥和密码只需保存在虎符服务端，不必复制到每台机器。每台设备用自己的 Ed25519 身份接入，并由管理员审批；此后每一次 npm 安装、PyPI 或 Cargo 下载、Git 拉取/推送、模型下载或动态凭据申请，都要先通过显式的设备策略检查，再由虎符流式代理，或签发可回收的短期凭据。

项目提供带浏览器管理控制台的无头服务端、内嵌同一控制台的 Windows 桌面版，以及可配合分发 Agent Skill 使用的 `hufu` CLI。

**什么是 Ed25519？** 它是一种公钥数字签名算法。虎符为每台设备生成独立的密钥对：私钥留在设备端，服务端用公钥验证设备对随机挑战的签名，确认设备确实持有对应私钥。它解决的是设备身份认证，能访问哪些资源仍由管理员审批与授权策略决定。Ed25519 用于签名而非加密，不需要向设备分发上游长效凭据。


## 三款应用，同一套可信体系

<table>
  <tr>
    <th align="center" width="33%">虎符桌面版</th>
    <th align="center" width="33%">虎符服务端</th>
    <th align="center" width="33%">虎符命令行客户端</th>
  </tr>
  <tr>
    <td align="center"><img src="cmd/hufud/assets/hufu-desktop.png" width="112" alt="显示器虎符图标"></td>
    <td align="center"><img src="cmd/hufud/assets/hufu-server.png" width="112" alt="服务器虎符图标"></td>
    <td align="center"><img src="cmd/hufu/assets/hufu-cli.png" width="112" alt="终端虎符图标"></td>
  </tr>
  <tr>
    <td align="center"><code>hufud-desktop.exe</code></td>
    <td align="center"><code>hufud</code> / <code>hufud.exe</code></td>
    <td align="center"><code>hufu</code> / <code>hufu.exe</code></td>
  </tr>
  <tr>
    <td>Windows 本机管理：内嵌凭据网关和原生管理窗口，一键审批设备、配置权限、查看审计。</td>
    <td>无头部署：在服务器或容器中运行同一凭据网关，通过 HTTPS 浏览器控制台管理。</td>
    <td>开发设备与 Agent：登记独立设备身份，让 Git、npm 等原生工具按授权访问资源，不持有上游长效凭据。</td>
  </tr>
</table>

**桌面版和服务端是同一网关的两种运行形态，命令行客户端是访问网关的一端**。个人用户可在 Windows 上运行桌面版；长期自托管可选择无头服务端；其他开发设备安装 CLI 即可接入。Windows 桌面版与服务端发行包均附带同版本 CLI。


## 解决的问题

- 上游长效凭据（npm 令牌、Git 访问令牌、云密钥、Vault 令牌）散落在每台开发机的 dotfiles、CI 变量和命令历史中，一台笔记本失陷就会全部泄露。
- 共享令牌无法按设备、按仓库收窄范围；泄露后难以快速撤销而不波及所有使用者。
- 只读权限常常隐含写入或发布权限，共享凭据也留不下可用的按设备审计记录。
- 短期凭据更安全，但在既有工作流里发放与回收通常要自己写胶水代码。

虎符把长效密钥留在服务端，把设备审批与资源授权分开，并分别授予读取、写入、发布和凭据操作权限。软件包与 Git 流量尽可能走受控流式代理；对本身签发短期凭据的平台（GitHub App、Git OAuth、Vault/OpenBao），由虎符负责签发、跟踪和撤销。

## 核心功能

- **设备身份与审批** —— Ed25519 设备身份保存在操作系统钥匙串（或显式选择的加密身份文件）；通过带外接入码（`hufu connect`）一条命令接入，8 位 Device Flow 短码限时有效，由管理员人工审批。安全存储不可用时明确报错，绝不静默退化为明文文件。
- **默认拒绝的授权** —— 审批通过不会自动获得任何资源。策略按设备、资源和操作显式配置；暂停或撤销设备会立即使其活跃会话与已签发凭据失效。
- **受管上游平台** —— npm registry scope、PyPI、Cargo、Hugging Face、ModelScope、Docker Hub / GHCR 及其他 OCI 镜像仓库、通用 Git 服务（GitLab、Gitea、Gitee、Forgejo、Bitbucket、GitCode、CNB、Codeup、自建 Git）、Git OAuth、GitHub App 单仓库短期票据，以及 Vault / OpenBao 动态凭据（数据库、云 STS、SSH OTP）。
- **传输与静态保护** —— TLS 1.3 Admin HTTPS；mTLS 隧道（ALPN `hufu/1`，yamux Control/Proxy 双流）；带外 SPKI 固定；Provider 凭据逐行使用 AES-256-GCM 的 DEK/KEK 信封加密。
- **管理控制台** —— 首页、设备、平台、访问记录、设置五个视图；CSRF 与 Origin 校验；高危操作要求管理员登录密钥复核；可选 TOTP 二步验证；凭据只写不回显；append-only 审计与 SSE 实时事件；设备撤销；全局紧急熔断。
- **CLI 与 Agent Skill** —— `trust add`、`connect`、`bind`、`exec`、`git-helper`、`status`，文档化处支持 JSON 输出；另有可分发的 [Agent Skill](agent-skill/README.md) 与机器可校验的 CLI 合约。
- **运维与更新** —— 跨进程锁下的在线 SQLite 备份、恢复与 KEK 轮换；带备份的 schema 迁移；Windows 桌面版通过独立更新助手完成分阶段更新，支持回滚与中断事务恢复。

## 快速开始

### Windows 桌面版

1. 从 [Releases](https://github.com/bloodarea/hufu/releases) 下载 `hufu-0.2.0-windows-desktop-amd64.zip`，解压后启动 `hufud-desktop.exe`。请保留同目录的 `hufu.exe` 与 `runtime\` 文件夹。需要 Microsoft Edge WebView2 Runtime。
2. 首次启动时，虎符启动内置服务，在 `%APPDATA%\hufu` 创建受保护的 KEK，创建首个管理员，并直接打开已登录的控制台。
3. 概览页会显示接入码。在客户端机器执行 `hufu connect <接入码>`，再在控制台批准返回的 8 位短码。

### 从源码构建

需要 Go 1.27.3；Windows 桌面版构建还需要 MinGW-w64（gcc、g++、objcopy）。

```powershell
sh scripts/build.sh
.\bin\windows-amd64\hufud-desktop.exe serve --data-dir .\data
```

### 无头服务端

```sh
./hufud serve --web --data-dir ./data --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

在服务器本机打开 `https://127.0.0.1:8443` 创建首个管理员。无头服务端永远不会继承桌面版的免登录会话。

设备接入、首个平台与显式资源授权的完整步骤见[快速上手](docs/quickstart.md)。

## 文档

- [公开文档索引](docs/README.md)
- [快速上手](docs/quickstart.md)
- [CLI 说明](docs/cli.md)
- [管理控制台](docs/admin-console.md)
- [安全模型](docs/security.md)
- [运维：备份、恢复、KEK 轮换](docs/operations.md)
- [构建与使用](docs/build-and-run.md)
- [更新与版本](docs/update.md)
- [第一次连接平台](docs/upstream-first-connection.md)
- [Agent Skill](agent-skill/README.md)
- [更新日志](CHANGELOG.md)

## 状态与兼容性

- 当前产品版本：**0.2.0**；版本规则见 [SEMANTIC.md](SEMANTIC.md)。
- Windows x64 桌面版与无头版已在真实 Windows 机器上验证。Linux、macOS 版本经过交叉编译，交叉编译不等于各平台实机验证。
- Windows 桌面版需要 Microsoft Edge WebView2 Runtime；Linux、macOS 只运行无头服务端。
- 数据库结构版本与启动器契约版本独立于产品版本管理。

## 许可证

本仓库尚未声明许可证。
