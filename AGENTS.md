# Hufu — Agent 红线纪律

本文件只规定两件事：**必须做的** 和 **绝对不能做的**。
具体业务知识请查阅 `.agents/skills/` 目录下对应的 Skill 文件。
文件级的注意事项请阅读各源码文件顶部的文件头注释。

---

## 必须做的

1. **先读 Skill 再动手** — 执行任何业务任务前，如果 `.agents/skills/` 下已有对应的 SKILL.md，必须先阅读再动手。Skill 不是无条件创建的——只有在某个业务领域反复踩坑或雷点较多时，才值得沉淀为 Skill；创建前必须先向用户提出候选提案，获得授权许可后再创建。
2. **遵守三层上下文** — AGENTS.md（红线）> .agents/skills/（业务知识）> 文件头注释（踩坑经验）。三层冲突时，上层优先。
3. **凭据零信任** — 任何涉及密钥、Token、证书的代码变更，必须确认：长效凭据不出服务端、客户端不可导出、日志不含敏感值。
4. **权限默认拒绝** — 新增 API / 资源路径 / 操作类型时，默认 deny，必须有显式 allow 规则才可放行。
5. **流式处理大流量** — 代理请求必须使用流式传输（streaming），严禁将请求体或响应体一次性读入内存。
6. **设备撤销立即生效** — 设备状态变更为 revoked / suspended 后，所有该设备的活跃连接和已签发凭据必须立即或尽快失效。
7. **测试跟着变更节奏走，不反复折腾** — 新增功能或对功能做实质性改变时，允许先实现、事后一次性补测试；**实现过程中不要为了迁就中间状态反复调整已有测试**。修 BUG 时，才在修复的同时把所有受影响的测试一并更新完成。一次变更应只动该动的测试，不出现「改一步、牵连三处测试」的连锁反应。合入前必须已有对应测试。
8. **动态凭据必须可回收** — 签发的任何动态凭据（DB 临时账号、STS Token、SSH 临时密钥）必须有到期时间 + 主动回收路径 + 异常清理机制。
9. **文档分区存放** — `/docs/` 只放已实现功能的说明文档；未实现、待实现、阻塞中等开发过程文档一律存放到 `/docs/internal/`，两者不得混存。
10. **旧版文档归档** — 当文档更新产生新版本时，必须将旧版本文档归档至该文档所在目录下的 `olds/` 子目录中，避免同一目录多版本混杂。
11. **冗余测试归档，不留死测试** — 被新实现取代、或已不再覆盖任何真实行为的测试，必须删除或归档到同目录下的 `olds/` 子目录，不得留在原处继续跑。**Go 测试仅移到子目录不算归档**：`go test ./...` 仍会编译并运行它（实测确认）。归档时必须去掉 `.go` 后缀（例如 `x_test.go.archived`），或加 `//go:build ignore` 构建标签，让它真正退出构建。误报、重复覆盖、只为迁就中间状态而写的测试都不该长期留在套件里。

## 绝对不能做的

1. **禁止硬编码凭据** — 代码、配置模板、测试 fixture 中不得出现真实密钥、Token 或密码。
2. **禁止长效凭据下发客户端** — 任何 API 和功能都不得将上游长效凭据（PAT、Refresh Token、私钥等）返回给客户端，无论加密与否。
3. **禁止敏感值入日志** — 日志、审计记录、错误消息中不得包含凭据明文、密钥材料或可用于重放的 Token。
4. **禁止开放代理（SSRF）** — 服务端代理只允许访问已注册的上游平台 URL 白名单，严禁客户端通过任意目标地址让服务端发起请求。
5. **禁止读取权限隐含写入** — 读取权限不得自动获得写入、发布或删除能力，必须独立授权。
6. **禁止绕过设备审批** — 任何设备必须经过管理员审批后才能获得受管资源的访问能力，不得有"默认通过"的后门。
7. **禁止静默退化安全存储** — 当平台无法提供安全凭据存储（Keychain / Credential Manager / Secret Service）时，不得静默回退到明文文件存储，必须向用户明确提示。
8. **禁止破坏审计链** — 不得提供批量删除审计日志的功能，不得在普通管理操作中意外清除历史访问记录。


## Product version and release discipline

- Read [SEMANTIC.md](SEMANTIC.md) before choosing a release version.
- Product versions use SemVer 2.0.0, with the sole source in
  `internal/version/version.go`. The CLI/Skill retain a compatible v prefix;
  release archive names and update manifests use bare versions.
- Keep Skill contract, release manifest, and built binaries consistent.
  Bump according to compatibility impact, not build count. Database schema
  and launcher contracts are separate versions.
- Never reuse a published version or silently overwrite different release
  bytes. Building locally does not authorize tagging, pushing or publishing.
