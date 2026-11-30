---
name: npm-integration
description: npm 注册表集成——如何让 npm 透明使用 Hufu 管理的凭据访问私有包。
---

# npm 注册表集成

## 遇到什么事

需要实现或修改 npm registry 代理、npm 认证注入、包发布权限控制时。

## 该怎么做

### 接入方式
Hufu 客户端在本地启动轻量 HTTP 代理，配置 npm 使用：
```
npm config set registry http://localhost:<hufu-npm-port>/
# 或按 scope 配置
npm config set @myorg:registry http://localhost:<hufu-npm-port>/
```

### 请求处理
1. npm 请求到达本地代理。
2. Hufu 判断目标包是否为受管私有包：
   - **公有包** → 直接透传到上游 npm registry（不注入凭据，不走服务端）。
   - **私有包（读取）** → 向 Hufu 服务端请求认证，以凭据代理或短期 Token 方式访问上游。
   - **包发布** → 单独检查 publish 权限，权限不足直接拒绝。
3. 响应流式回传给 npm。

### 公有 vs 私有判断
- 由服务端权限策略中的资源定义决定。
- 未在策略中注册的 scope/package → 视为公有，直连上游。

### 注意事项
- npm 的认证头格式因 registry 而异（Bearer token / Basic auth / `_authToken`），需按上游类型适配。
- `npm publish` 和 `npm install` 是不同操作类型，权限独立检查。
