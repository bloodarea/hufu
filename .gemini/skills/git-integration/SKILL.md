---
name: git-integration
description: Git 凭据集成——如何让 git 命令透明使用 Hufu 管理的凭据。
---

# Git 凭据集成

## 遇到什么事

需要实现或修改 Git credential helper、Git 代理、Git 相关的权限配置时。

## 该怎么做

### 接入方式
Hufu 客户端作为 Git credential helper 运行：
```
git config --global credential.helper '/path/to/hufu-client credential-helper'
```

### credential helper 协议
Git 调用 credential helper 时传入 `get` / `store` / `erase` 命令：
1. `get` — Hufu 客户端根据请求的 host + path 判断所需平台和资源，向服务端请求凭据。
2. `store` — Hufu 场景下一般忽略（凭据由服务端管理）。
3. `erase` — 通知服务端该凭据已失效（可触发重新申请）。

### 平台路由
- 请求 URL 匹配到 GitHub App 仓库 → 走短期 Token + 直连。
- 请求 URL 匹配到 PAT-only 平台 → 走凭据代理（返回代理地址和临时认证）。
- 请求 URL 未匹配任何受管平台 → 透传给下一个 credential helper。

### 注意事项
- credential helper 进程必须快速响应（Git 会阻塞等待），超时设置 30 秒。
- 不同平台的 URL 格式差异大，匹配逻辑需覆盖：
  - `github.com/owner/repo`
  - `gitlab.example.com/group/subgroup/repo`
  - `gitee.com/owner/repo`
  - 自建 Git（任意域名 + 路径）
