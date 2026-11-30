# Hufu（虎符）

> **「合符验真，见符不见玺」**

面向个人开发者和小型团队的轻量级跨平台凭据管理与代理网关。

## Hufu 是什么？

开发者在多台设备（Windows / Linux / macOS / 容器）上使用 Git、npm、各类代码托管和云服务时，需要分别配置 PAT、Refresh Token、Registry Token 等凭据。这些凭据容易散落在各处，难以统一管理和回收。

Hufu 将上游平台的长效凭据集中保管在自托管服务端，让经过授权的设备通过受控通道按需获取访问能力——设备上永远不会出现上游长效密钥原文。

## 核心能力

- **长效凭据集中管理** — 上游密钥只存在于服务端，客户端无法导出。
- **独立设备身份** — 每台设备独立身份，可随时审批、暂停、撤销。
- **最小权限 & 默认拒绝** — 权限细分到平台 / 仓库 / 包 / 操作类型。
- **三种访问模式**
  - *短期授权 + 数据直连* — 适用于 GitHub App 等支持细粒度短期 Token 的平台。
  - *服务端凭据代理* — 适用于 PAT 类平台；流式代理，大文件不吃内存。
  - *动态短期凭据* — 通过 Vault / OpenBao 按需申请 DB / 云 / SSH 临时凭据，自动回收。
- **原生工具无感接入** — `git`、`npm`、`psql` 等保持原有使用习惯。
- **审计追踪** — 每次访问记录设备、目标、操作、结果；日志中不含敏感凭据。
- **Web 管理控制台** — 管理平台、设备、权限、审计日志；全局紧急熔断开关。
- **Agent Skill** — 可独立分发的 AI Agent 技能包，安装后 Agent 即可正确使用 Hufu CLI。

## 计划支持平台

| 类别 | 平台 | 接入方式 |
|------|------|----------|
| GitHub | GitHub App | 短期授权 + 直连 |
| OAuth2 Git | GitLab、Gitee、Gitea、Forgejo、Bitbucket、GitCode | 凭据代理 |
| PAT / 私有 Git | CNB、Codeup、自建 Git 服务 | 凭据代理 |
| 模型仓库 | Hugging Face、ModelScope | Token + 直连 |
| 包管理 & 制品库 | npm、PyPI、Cargo、Docker Hub、GHCR | 代理 + 直连 |
| 动态凭据 | HashiCorp Vault、OpenBao | 按需申请 |

## 项目结构

```
hufu/
├── AGENTS.md               # AI Agent 红线纪律（必须做 / 绝对不能做）
├── skills/                 # 业务知识沉淀（开发踩坑后经授权逐步创建）
├── api/                    # API 定义（OpenAPI / protobuf）
├── web/                    # 管理控制台前端源码
├── deploy/                 # 部署配置（Docker、systemd）
├── scripts/                # 构建、测试、发布脚本
├── tools/                  # 开发工具（lint、codegen）
├── docs/                   # 公开文档（仅放已实现功能说明）
│   └── internal/           # 内部 / 未实现 / 阻塞中过程文档（已 gitignore）
├── references/             # 参考实现代码仓库（已 gitignore）
├── agent-skill/            # 可分发的 Hufu CLI Agent Skill 包
├── cmd/                    # （规划中）CLI 入口（hufu-server、hufu-client）
├── internal/               # （规划中）服务端、客户端与共享内部代码
├── pkg/                    # （规划中）公共库代码
├── go.mod / go.sum         # （规划中）Go 模块清单
├── README.md
└── README_ZH.md
```

## 开发阶段

| 阶段 | 目标 | 状态 |
|------|------|------|
| 1 | 设备接入与双向认证基础 | 🔲 未开始 |
| 2 | 第一条真实凭据代理业务（Git PAT） | 🔲 未开始 |
| 3 | v0.1 日常使用闭环（Web UI、GitHub App、Agent Skill） | 🔲 未开始 |
| 4 | 平台生态扩展 & 动态凭据（Vault） | 🔲 未开始 |

## 快速开始

> 🚧 Hufu 目前处于需求梳理与设计阶段，尚无可运行代码。

## 许可证

待定

---

📖 [English Documentation →](README.md)
