---
name: permission-policy
description: 权限策略引擎——如何设计和评估设备对上游资源的访问权限。
---

# 权限策略引擎

## 遇到什么事

需要实现或修改权限模型、策略评估、权限 CRUD API 时。

## 该怎么做

### 权限维度
权限策略由以下维度组合：
- **设备** — 哪台设备
- **平台** — 哪个上游平台（GitHub / GitLab / npm 等）
- **资源** — 哪个具体资源（仓库路径、包名 + scope、数据库名等）
- **操作类型** — read / write / publish / dynamic-credential / admin

### 评估规则
1. 默认拒绝：没有匹配的 allow 规则 → deny。
2. 精确匹配优先于通配符匹配。
3. deny 规则优先于 allow 规则（如果存在 deny 规则）。
4. read 权限不隐含 write；write 不隐含 publish。每种操作独立授权。

### 权限生效时机
- 权限修改后立即生效于后续新请求。
- 对已建立的长连接（如 Git smart HTTP 正在传输中），在当前操作完成后的下一次操作生效。
- 设备 revoked 是例外：立即断开所有连接。

### 数据模型建议
```
PolicyRule {
  device_id:    UUID
  platform:     string        // "github", "npm", ...
  resource:     string        // "owner/repo", "@scope/pkg", "*"
  operations:   []string      // ["read"], ["read", "write"], ...
  effect:       "allow" | "deny"
  constraints:  {}            // token_ttl_max, ip_whitelist, ...
  enabled:      bool
}
```
