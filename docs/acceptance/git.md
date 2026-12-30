# Git 上游真机验收

每次只验收一个上游和一个已批准的设备。准备有非空 HEAD 的**私有专用验收仓库**；不要用公共仓库证明认证，不要用生产仓库练习推送。不把令牌、OAuth 密钥、GitHub App 私钥或带凭据的网址贴到工单、命令行、Shell 历史或验收截图。上游凭据只从管理台录入。运行支持对应功能的同一版本 `hufud` 和 `hufu`。

## 1. 配对并确认测试对象

1. 在设备上用 [CLI 手册](../cli.md)的方式绑定自己的 Hufu 服务；在管理台确认设备为 active。
2. 在管理台添加平台并记录平台 ID。分开授权 `git:pull` 和 `git:push`，资源填写仓库精确路径（相对于平台 HTTPS 基础地址，去掉末尾 `.git`），不用通配符。
3. 校对平台基础地址和克隆地址中的路径前缀，保留上游克隆界面给出的 HTTPS 格式（某些服务器挂在子路径，某些 URL 不带 `.git`）。不要允许 HTTPS 降级、重定向或客户端凭据回退。
4. 在独立的 Bash shell 中以你自己的值替换这些**非秘密**参数。验收后退出此 shell。

```bash
set +x
export HUFU_SERVER='hufu.example.net:8444' # 用设备绑定页的真实隧道地址
export HUFU_GIT_PROVIDER='your-provider-id'
export HUFU_GIT_UPSTREAM='https://git.example.net'
export HUFU_GIT_REPO='https://git.example.net/team/demo.git'
# 可选：--data-dir /absolute/path、--identity-file /absolute/path 与
# --identity-passphrase-file /absolute/path 加在 hufu 子命令前。
hufu status --connect --json # 必须 trusted=true 且 connection=connected
```

### 通用 PAT/HTTPS 凭据与 OAuth 代理

用 [Git-only 只读验收脚本](../../scripts/acceptance/hufu-git-smoke.sh) 验收上面相同变量（Linux/macOS 的 Bash；Windows 可按下方等效 Git 命令在可访问同一配对身份的 shell 中运行）。脚本不绑定设备、不克隆工作副本、不推送、不输出仓库内容和客户端诊断。给现有加密身份文件时使用脚本的 `HUFU_SMOKE_IDENTITY_FILE` 和 `HUFU_SMOKE_PASSPHRASE_FILE` 两个绝对路径。手工运行时务必在干净临时目录，关闭 Git 的全局/system helper、trace、提示和用户预设 URL 改写：

```bash
hufu exec --provider "$HUFU_GIT_PROVIDER" --upstream "$HUFU_GIT_UPSTREAM" -- \
  git -c http.followRedirects=false ls-remote --exit-code "$HUFU_GIT_REPO" HEAD
```

应返回 HEAD 的对象 ID。随后在同一仓库取消 `git:pull` 或换一个未授权的**验收**仓库，确认失败，并从 Hufu 审计核对设备、精确资源和允许/拒绝记录；完成后恢复所需最小测试权限。不要用 `git ls-remote` 直接访问公网作为代理成功证据。

| 方案 | 管理台填法及验收条件 |
| --- | --- |
| GitLab、Gitee、Gitea、Forgejo、Codeberg、自建 Git | 选访问令牌/通用 Git 平台。用该实例认可的 Git 用户名和 HTTPS Git 凭据；令牌必须对本验收仓库有效。 |
| CNB | 基础地址通常为 `https://cnb.cool`；Git 用户名 `cnb`，凭据为 CNB 访问令牌。多级团队保留全路径；不要人为添加 `.git`。参见 [CNB Git 地址](https://docs.cnb.cool/en/guide/git-access.html)。 |
| Codeup | 使用仓库详情页提供的实际 HTTPS 组织/地域地址和 HTTPS 克隆账号。组织前缀若已配置在基础地址里，权限资源不再重复前缀；按组织支持的方式选 HTTPS 密码或可用于 Git 的 PAT，不把 OpenAPI 专用令牌当作必然可用。参见 [Codeup Region 组织指南](https://help.aliyun.com/zh/yunxiao/getting-started/new-regional-organization-quick-start)。 |
| Bitbucket Cloud | 带 Git scope 的账号 API 令牌用 `x-bitbucket-api-token-auth`；仓库/项目访问令牌则用 `x-token-auth`。参见 [API 令牌](https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/) 和 [仓库访问令牌](https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens-for-a-repository/)。 |
| GitCode | 首先用官方说明支持拉取/推送的 [PAT](https://docs.gitcode.com/en/docs/help/home/user_center/security_management/user_pat/) 和实际 Git 账号。 |

### OAuth Git：先验授权，再验 Git

- 先在上游为测试应用登记管理台准确的 HTTPS 地址加 `/oauth/git/callback`（包括主机、端口、路径），用同一浏览器中的同一个已登录管理台会话完成授权，不能复制回调到另一浏览器。管理台发起时不填刷新令牌；填写授权端点、令牌端点、客户端 ID，及供应商允许的最小 Git 权限；机密客户端填匹配的密钥。
- 只在上游确认回调和 S256 PKCE 均支持时验收网页授权。除代码明确固定的供应商端点外，不接受不同来源的自定义端点。兼容性不符则保留手动凭据路径：由获授权操作者使用供应商支持的流程取得**刷新令牌**，只粘贴到管理台，不把授权码、访问令牌和客户端密钥混填，也不要为通过验收放宽校验。
- 单独测取消授权或会话失效，确认管理台未创建平台；正常授权后用只读脚本检查私有仓库，再跑一次确认刷新可持续。上游会轮换刷新令牌时，第二次访问与有计划的服务重启后访问都应成功。审计仅留结果与范围，不附带 OAuth 网址原文。
- GitLab 常用 `/oauth/authorize` 和 `/oauth/token`，Git HTTPS 用 Basic；Git 读写所需 scope 按实例文档配置。Gitea/Forgejo 常见 `/login/oauth/authorize` 和 `/login/oauth/access_token`，Gitea 可从 `read:repository` 开始（见 [Gitea OAuth 说明](https://docs.gitea.com/development/oauth2-provider/)）；实际实例、用户和 Smart HTTP 权限仍需验。
- Gitee 使用注册应用实际提供的 OAuth 地址及该账号 Git 权限；不要从 OAuth API 成功推断可拉/推。Bitbucket Cloud 使用 [Atlassian 的 OAuth Consumer](https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/)，客户端认证为 Basic，Git 使用 `x-token-auth`，权限受 Consumer 与工作区约束。不要把文档中 OAuth 端点存在当成该 Consumer 已验证 S256；不能完成网页授权时改验手动刷新令牌或 API 令牌。
- [GitCode OAuth 文档](https://docs.gitcode.com/docs/apis/oauth/)主要演示 OAuth API Bearer。收到刷新令牌不证明该令牌能访问 Git Smart HTTP；须用本清单的私库 Git 读写分别验证。若站点不提供相应 Git 授权或不兼容本流程，OAuth Git 标记为未通过，不把 PAT 的成功计为通过。

## 2. GitHub App（单仓库短票，Git 直连）

应用安装只授权测试仓库；管理台给这个安装保存一次 App ID、Installation ID 与 PEM 文件。仓库可先不填，之后在「已添加的平台 → 平台管理 → 登记仓库」逐行填写精确的 `owner/repo=数字仓库ID`。编号必须由管理员和 GitHub 仓库 API 核对；登记不验证真实上游，也不自动增加设备权限。在「设备权限」选择一个已登记仓库，配置 `short_token` 策略、有限 TTL 及独立读/写操作。同一平台可以有多条不同设备、不同仓库的权限，不需要重复保存私钥。与同主机同前缀的另一个 provider 配置重叠时会因歧义被拒，不要把 PAT 和 App 同时注册到相同前缀。真机要能从客户端直连 GitHub HTTPS、从 Hufu 服务访问 GitHub API；短票 Git 不经过通用代理。

在新建临时目录启用独立 Git 配置，不要用 `git credential fill` 或手工执行 helper 以免打印短票。先在可信 PATH 中确认 `hufu` 指向本次验收使用的发行版：

```bash
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
unset GIT_TRACE GIT_TRACE_CURL GIT_CURL_VERBOSE GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_ASKPASS SSH_ASKPASS
git -c credential.helper= -c 'credential.helper=!hufu git-helper' \
  -c credential.useHttpPath=true -c http.followRedirects=false \
  ls-remote --exit-code "$HUFU_GIT_REPO" HEAD
```

默认 helper 只请求读票，即使设备也允许写。下面的单次 push helper 明确请求写票；实际票仍需要服务器 `git:push` 正向策略及应用 Contents: Write，并绑定同一仓库。若需给 helper 指定加密身份路径，把对应的 Hufu 全局参数写在 `git-helper` 前（严格引用路径，避免 shell 展开），只用于当前验收。

## 3. 可选写验收（真实推送，默认不做）

操作者先确认目标为**专用、非生产仓库**，没有触发外部发布的 CI/Webhook。只推一个独立测试分支，不覆盖现有分支，不 force、不改默认分支、不推标签。先保持 pull-only 策略验证拒绝；再给同一设备、平台、资源添加 `git:push` 后验证成功。同名分支已存在就停止改用新分支，不复用。

```bash
work=$(mktemp -d)
git -C "$work" init
git -C "$work" -c user.name=HufuFixture -c user.email=hufu-fixture@example.invalid \
  commit --allow-empty -m 'Hufu isolated write acceptance'
ref="refs/heads/hufu-smoke-$(date -u +%Y%m%dT%H%M%SZ)-$$"
```

只执行与当前方案对应的命令：

```bash
# PAT / OAuth：默认 exec 不转发 Git 写入，明确 --allow-push
hufu exec --provider "$HUFU_GIT_PROVIDER" --upstream "$HUFU_GIT_UPSTREAM" --allow-push -- \
  git -C "$work" -c http.followRedirects=false push "$HUFU_GIT_REPO" "HEAD:$ref"

# GitHub App：明确请求写票，仅限本次 Git 进程
git -C "$work" -c credential.helper= -c 'credential.helper=!hufu git-helper --allow-push' \
  -c credential.useHttpPath=true -c http.followRedirects=false push "$HUFU_GIT_REPO" "HEAD:$ref"
```

用相同方案的**只读**命令 `ls-remote --exit-code <cloneURL> "$ref"`，期望对象 ID 与 `git -C "$work" rev-parse HEAD` 一致。记录仓库、分支、PASS/FAIL 与审计时间；按组织流程通过供应商 UI 清理该测试分支并撤销临时写权限。写操作失败不跳过负向验收，不用公开仓库或自己的缓存作为结果。

## 当前证据及边界

- 本地隔离测试测过真实 Gitea/Chromium OAuth 网页授权、真实 Git/Gitea PAT 读写及协议兼容的上游 fixture。GitHub App 的 helper 策略可用本地 HTTPS 签发 fixture 检查权限和仓库 ID，不能替代 GitHub 真实组织的 App 安装/分支规则。
- GitLab.com、Gitee、Forgejo、Bitbucket Cloud、GitCode、CNB、Codeup 和 GitHub SaaS 需用测试账户及专用私库各留验收记录，未执行不能勾选。

重跑隔离的真实二进制验收（不需要厂商账户；需已安装 Git、Bash、Node、npm 与本项目 Go 工具链）：

```bash
HUFU_CLI_E2E_HEADLESS=1 HUFU_RUN_CLI_E2E=1 HUFU_RUN_DEVICE_SMOKE_E2E=1 \
  go test ./internal/runtime -run '^Test(RealCLIBindApproveAndProxy|RealCLIGitHelperShortToken)$' -count=1 -v
```

该用例运行实际 Git helper 读写授权检查，并通过 Git-only 脚本验证已授权私库可读、未授权仓库拒绝。GitHub SaaS 上实际 push、分支限制和安装权限仍按本页的专库程序另验。
