# Hufu（虎符）

[English](README.md) | 中文文档

> **「合符验真，见符不见玺」**

面向个人开发者和小型团队的轻量级跨平台凭据管理与代理网关。

> **项目状态：** 需求梳理与架构设计阶段，尚无可运行代码。

## 项目简介

开发者在 Windows、Linux、macOS 及容器等多台设备上使用 Git、npm、代码托管平台和云服务时，往往需要分别配置 PAT、Refresh Token、Registry Token 等凭据。长效凭据散落各地，容易带来泄漏风险，也难以统一轮换和撤销。

Hufu 将上游平台的长效凭据集中保管在自托管服务端，为经过审批的设备提供受控、可审计的访问授权——客户端设备全程不接触上游长效密钥原文。

## 核心能力

- **长效凭据集中托管** — 上游长效密钥仅保存在服务端，客户端无法查看或导出。
- **独立设备身份与生命周期** — 每台设备拥有独立身份，需经管理员审批后接入，可随时单独暂停或撤销。
- **最小权限与默认拒绝** — 权限精确到设备、平台、资源（仓库、包作用域等）及操作类型（`read`、`write`、`publish`）。
- **三种访问模式**
  - **短期授权 + 数据直连** — 适用于 GitHub App 等支持细粒度短期 Token 的平台，大流量数据直接走客户端与上游之间。
  - **服务端凭据代理** — 适用于 PAT 类平台，流式转发请求与响应，避免内存膨胀；公有资源保持直连。
  - **动态短期凭据** — 配合 HashiCorp Vault / OpenBao 按需申请数据库、云平台及 SSH 临时凭据，使用后自动回收。
- **原生工具无感接入** — 兼容 `git`、`npm`、`psql` 等命令行工具，尽量不改变原有操作习惯。
- **访问审计追踪** — 完整记录访问设备、目标资源、操作类型、结果与拒绝原因，日志绝不记录敏感凭据。
- **Web 管理控制台** — 统一管理上游平台、设备状态、访问权限与实时审计记录，提供全局紧急熔断开关。
- **Agent Skill 分发** — 提供可独立安装的 Agent Skill 包，帮助 AI Agent 在授权范围内准确调用 Hufu CLI。

## 计划支持平台

| 类别 | 平台 | 访问模式 |
|------|------|----------|
| GitHub | GitHub App | 短期授权 + 直连 |
| OAuth2 Git | GitLab、Gitee、Gitea、Forgejo、Bitbucket、GitCode | 凭据代理 |
| PAT / 私有 Git | CNB、Codeup、自建 Git 服务 | 凭据代理 |
| 模型仓库 | Hugging Face、ModelScope | 短期授权 + 直连 |
| 包管理与制品库 | npm、PyPI、Cargo、Docker Hub、GHCR | 代理 + 直连 |
| 动态凭据 | HashiCorp Vault、OpenBao | 按需申请与回收 |

## 仓库结构

```text
hufu/
├── AGENTS.md               # AI Agent 红线纪律（必须做 / 绝对不能做）
├── skills/                 # 业务知识沉淀（开发踩坑后经用户授权逐步创建）
├── api/                    # API 定义（OpenAPI / Protobuf）
├── web/                    # 管理控制台前端源码
├── deploy/                 # 部署配置（Docker、systemd）
├── scripts/                # 构建、测试、发布脚本
├── tools/                  # 开发工具（lint、codegen）
├── docs/                   # 公开文档（仅存放已实现功能说明）
│   └── internal/           # 内部设计、待实现与阻塞中过程文档（已 gitignore）
├── references/             # 参考实现代码仓库（已 gitignore）
├── agent-skill/            # 可分发的 Hufu CLI Agent Skill 包
├── cmd/                    # （规划中）CLI 入口（hufu-server、hufu-client）
├── internal/               # （规划中）服务端、客户端与共享内部代码
├── pkg/                    # （规划中）公共库代码
├── go.mod / go.sum         # （规划中）Go 模块清单
├── README.md
└── README_ZH.md
```

## 开发路线

| 阶段 | 目标 | 状态 |
|------|------|------|
| 第一阶段 | 可信设备接入与双向认证基础 | 未开始 |
| 第二阶段 | 第一条真实凭据代理业务闭环（Git PAT / npm） | 未开始 |
| 第三阶段 | v0.1 日常使用闭环（Web 控制台、GitHub App、Agent Skill） | 未开始 |
| 第四阶段 | 平台生态扩展与动态凭据（Vault / OpenBao） | 未开始 |

## 许可证

待定
