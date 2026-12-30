# Hufu 公开文档索引

本目录保存面向用户、集成开发者和运维人员的公开文档；文档主要为中文。产品版本与版本规则见 [SEMANTIC.md](../SEMANTIC.md)，版本变更见 [CHANGELOG.md](../CHANGELOG.md)。

## 开始使用

- [快速上手](quickstart.md)：Windows 桌面版最短路径、无头/浏览器版、设备接入与首个平台配置。
- [第一次连接平台](upstream-first-connection.md)：准备凭据、登记资源，并为具体设备授权。
- [CLI 说明](cli.md)：`hufu` 命令、参数、输出与退出码；机器可校验的合约见 [cli-contract.tsv](../agent-skill/cli-contract.tsv)。
- [Agent Skill](../agent-skill/README.md)：可分发的 Agent Skill 及其使用说明。

## 管理控制台与安全

- [管理控制台](admin-console.md)：五个视图、登录与证书、审批与授权、敏感操作复核。
- [安全模型与运维要求](security.md)：指纹与设备身份、凭据加密、KEK、撤销与审计边界。

## 构建、运维与更新

- [构建与使用](build-and-run.md)：构建产物、桌面版、无头版与受管资源用法。
- [运维手册](operations.md)：互斥锁、在线备份、恢复、KEK 轮换与升级。
- [更新与版本](update.md)：SemVer 版本规则、桌面更新流程与发布校验边界。

## 实机验收

- [实机验收手册](acceptance/README.md)：按平台拆分的验收用例与记录格式。
  - [Git 验收](acceptance/git.md)
  - [模型仓库验收](acceptance/models.md)
  - [软件包与镜像验收](acceptance/registries.md)
  - [临时凭据验收](acceptance/vault.md)

## 部署

- [部署说明](../deploy/INSTALL.md)：发布包目录结构、安装与启动说明。
