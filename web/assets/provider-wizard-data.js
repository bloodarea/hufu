// First-connect guidance only: no credentials, no outbound probes, and no changes
// to platform permissions. IDs match PROVIDER_PLATFORMS in app.js.
const gitVerify = [
  '批准一台测试设备，在「设置设备权限」只允许读取一个私有测试仓库。',
  '在这台设备上通过虎符读取测试仓库的最新提交，再到「访问记录」核对结果。不用公开仓库证明令牌有效。',
];
const gitScope = '设备权限填仓库的精确路径，去掉末尾 .git。平台网址已包含组织前缀时，权限里不要重复前缀。先只读，确需推送再单独开启。';
const git = (summary, prepare, configure, docs) => ({summary, prepare, configure:[...configure, gitScope], verify:gitVerify, docs});
const oauth = (summary, prepare, configure, docs) => ({
  summary,
  prepare:[...prepare, '在该应用设置里登记虎符表单显示的完整回调地址；网页授权需要平台支持 S256 安全校验。'],
  configure:[...configure, '用网页授权时，把「刷新令牌」留空，填应用编号、授权地址、令牌地址和最小授权范围；机密应用还需填客户端密钥。用当前管理台的同一浏览器会话完成平台确认。', '如果不支持网页授权，可使用平台正式签发的刷新令牌；不要把授权码、临时访问令牌或账号密码填进来。', gitScope],
  verify:['平台跳回虎符且创建成功，只说明授权流程完成；还没有验证私有仓库读写。', ...gitVerify],
  docs,
});
const pkg = (summary, prepare, configure, verify, docs) => ({
  summary, prepare, configure, verify:[verify, '检查「访问记录」是否显示这台设备访问了指定资源。不要把公开资源或本地缓存命中当作私有权限验证。'], docs,
});
const basicRegistry = '仓库要求用户名时，填写与令牌配对的用户名；留空时虎符使用 hufu-token。先请管理员确认私有源支持 HTTP Basic（用户名＋令牌）。';
const oci = (summary, prepare, configure, resource, docs) => ({
  summary, prepare,
  configure:[...configure, '只拉公开镜像可以将访问令牌留空；私有镜像填写仓库用户名和只读令牌，不填登录密码。', `设备权限只填 ${resource}，不带网址、标签或摘要；只勾选拉取。推送需要单独的上游写权限和设备授权。`],
  verify:['在已批准设备上通过虎符拉取指定测试镜像，从「访问记录」确认是虎符放行，不是本地缓存。', '验证私人权限必须用私有测试镜像；匿名拉取成功不代表私有令牌有效。'],
  docs,
});
const model = (summary, site, token, docs) => ({
  summary,
  prepare:[`在 ${site} 打开目标模型页，记下「所有者/仓库」、版本与要下载的文件名。`, `下载私有模型，请在${token}创建仅能读取该模型的访问令牌。平台已要求申请访问时，先获得模型访问资格。`],
  configure:['站点网址已固定，不需修改。公开模型的令牌可以留空；私有模型的令牌只填到虎符，不粘贴到终端、聊天或截图。', '设备权限填完整「所有者/仓库」，只选「下载模型文件」。'],
  verify:['使用已批准设备通过虎符下载指定版本的小文件，核对文件与访问记录。只验证公开模型不能证明私有令牌有效。', '公开文件可另外使用公开直连模式；私有文件走虎符，不承诺私有直连。'],
  docs,
});
const GITEA = ['Gitea 应用与令牌说明','https://docs.gitea.com/development/oauth2-provider/'];
const FORGEJO = ['Forgejo OAuth 应用说明','https://forgejo.org/docs/latest/user/authentication/oauth2-provider/'];
const guides = {
  githubapp: {
    summary:'一个 GitHub App 安装接入一次，多条仓库权限分别设置。',
    prepare:['打开 GitHub「Settings → Developer settings → GitHub Apps」，创建或选择专用应用。应用权限的 Contents 先选 Read-only（只读）。', '把应用安装到目标账号或组织，勾选这个安装需要管理的仓库。生成并下载应用私钥 .pem 文件。'],
    configure:['用应用详情页的 App ID（应用编号），不要误填 Client ID。用应用安装详情页的 Installation ID（安装编号）。', '上传 .pem 到虎符，不填 GitHub 密码。同一安装的私钥只需存一份。仓库可现在登记，也可之后在平台管理里点「登记仓库」。', '仓库全名与数字编号每行填一个，例如 team/project=123。编号可请管理员从 GitHub 仓库 API 的 id 字段核对。登记不等于授权。'],
    verify:['批准测试设备，再选一个登记过的私有仓库给它读取权限。有其他仓库时，按需新增不同的权限，不用重复添加平台。', '用虎符 Git 凭据助手读取最新提交，再看访问记录。虎符只给单个获准仓库签发短期凭据，不会把 GitHub App 私钥交给设备。'],
    docs:[['创建 GitHub App','https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app'],['生成应用私钥','https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps']],
  },
  genericgit:git('连接使用 HTTPS 访问的其他 Git 服务。', ['在目标仓库打开「克隆」，确认有 HTTPS 地址。向管理员索取仅限此测试仓库的 HTTPS Git 访问凭据和用户名。'], ['填服务的 HTTPS 根地址或管理员提供的固定挂载前缀。填服务认可的 Git 用户名和令牌，不使用浏览器登录密码。']),
  gitlab:git('用访问令牌连接 GitLab 仓库。', ['打开 GitLab 账号的「访问令牌」，或在组织允许时使用仅限测试仓库的项目访问令牌。拉取先选 read_repository。'], ['GitLab.com 可保留预填网址；自建实例改成其 HTTPS 地址。填写服务认可的 Git 用户名和令牌。'], [['GitLab 访问令牌','https://docs.gitlab.com/user/profile/personal_access_tokens/']]),
  gitea:git('用访问令牌连接自己的 Gitea 仓库。', ['打开 Gitea 用户设置的「应用」，生成仅有目标仓库读取权限的访问令牌。'], ['从 HTTPS 克隆地址核对站点和挂载前缀，填写该 Gitea 用户名和访问令牌。'], [GITEA]),
  gitee:git('用私人令牌连接 Gitee 码云仓库。', ['从 Gitee 个人设置的「私人令牌」创建新令牌，按账号页面选取支持 HTTPS Git 读取的最小范围。'], ['保留 Gitee 默认网址，填写账号的 Git 用户名和私人令牌。'], [['Gitee 帮助中心','https://help.gitee.com/']]),
  forgejo:git('用访问令牌连接 Forgejo 实例。', ['在 Forgejo「用户设置 → 应用」新建访问令牌；请管理员确认该令牌能读取目标仓库。'], ['填实例 HTTPS 根地址、Forgejo 用户名和令牌。'], [FORGEJO]),
  bitbucket:git('用 Bitbucket Cloud 的 API 令牌或仓库令牌连接。', ['在 Atlassian 账号创建带 read:repository:bitbucket 范围的 API 令牌，或由仓库管理员创建只读仓库令牌。'], ['账号 API 令牌使用预填的 x-bitbucket-api-token-auth；仓库访问令牌使用 x-token-auth。填写对应令牌，不填账号密码。'], [['Bitbucket API 令牌','https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/'],['Bitbucket 仓库令牌','https://support.atlassian.com/bitbucket-cloud/docs/using-access-tokens/']]),
  gitcode:git('用支持 HTTPS Git 的个人访问令牌连接 GitCode。', ['在 GitCode「个人设置 → 安全管理 → 个人访问令牌」准备支持 Git 拉取的令牌；确认账号能访问测试仓库。'], ['使用 GitCode 的实际 Git 用户名和该令牌，不要把仅能调 API 的令牌当成仓库凭据。'], [['GitCode 个人访问令牌','https://docs.gitcode.com/en/docs/help/home/user_center/security_management/user_pat/']]),
  cnb:git('用 CNB 访问令牌连接云原生构建仓库。', ['进入 CNB 的访问令牌管理，给测试仓库创建允许 Git 读取的令牌；从仓库页面复制实际 HTTPS Git 地址。'], ['Git 用户名通常为 cnb。CNB 仓库可能有多级团队，保留完整路径；不要给克隆地址自行加 .git。'], [['CNB Git HTTPS 指南','https://docs.cnb.cool/en/guide/git-access.html']]),
  codeup:git('连接阿里云云效 Codeup 组织中的仓库。', ['在目标仓库点「克隆 → HTTPS」，确认组织和地域网址。从云效个人设置或管理员处取得支持 HTTPS Git 的专用凭据。'], ['填该组织的 HTTPS 基础地址，保留必要的组织前缀，再填 HTTPS 克隆用户名与 Git 凭据。仅能用 OpenAPI 的令牌不能代替 Git 凭据。'], [['云效 Codeup 地域组织指南','https://help.aliyun.com/zh/yunxiao/getting-started/new-regional-organization-quick-start']]),
  codeberg:git('用访问令牌连接 Codeberg 仓库。', ['打开 Codeberg 的「设置 → 应用」，按目标仓库所需的最小读取权限生成访问令牌。'], ['使用 Codeberg 用户名和该令牌。'], [['Codeberg 用户指南','https://docs.codeberg.org/']]),
  'oauth-gitlab':oauth('用 GitLab 网页授权连接仓库。', ['在 GitLab「用户设置 → 应用」创建应用，拉取先选 read_repository，必要时再授予 write_repository。'], ['GitLab HTTPS Git 通常用 Basic。自建实例应核对预填的授权及令牌路径。'], [['GitLab OAuth 应用','https://docs.gitlab.com/integration/oauth_provider/']]),
  'oauth-gitee':oauth('用 Gitee 网页授权连接仓库。', ['通过 Gitee 的第三方应用设置注册 OAuth 应用，请管理员确认该应用可申请 Git 拉取所需范围。'], ['按注册应用中的实际端点和 Git 认证方式填写；能访问 OAuth API 不代表能拉取 Git 仓库。'], [['Gitee 帮助中心','https://help.gitee.com/']]),
  'oauth-gitea':oauth('用 Gitea 网页授权连接仓库。', ['在该 Gitea 实例的用户设置「应用」注册 OAuth2 应用；确认实例支持网页回调，读取可从 read:repository 开始。'], ['以该实例 HTTPS 网址预填授权和令牌路径；核对 Git HTTPS Basic 认证设置。'], [GITEA]),
  'oauth-forgejo':oauth('用 Forgejo 网页授权连接仓库。', ['在该 Forgejo 实例的「用户设置 → 应用」注册 OAuth2 应用，由管理员确认目标仓库读取范围。'], ['以实际实例 HTTPS 网址和官方端点为准；核对 Git HTTPS Basic 认证设置。'], [FORGEJO]),
  'oauth-bitbucket':oauth('用 Bitbucket Cloud OAuth 应用连接仓库。', ['在 Bitbucket 工作区设置中新建 OAuth Consumer，由工作区管理员配置仓库读取权限并确认网页授权兼容性。'], ['填写 Consumer 的 Key 和 Secret。Git HTTPS Basic 用户名通常是 x-token-auth。若该工作区无法完成网页授权，可以选独立的 Bitbucket 访问令牌入口。'], [['Bitbucket Cloud OAuth Consumer','https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/']]),
  'oauth-gitcode':oauth('用 GitCode 网页授权；需另行确认令牌支持 Git 仓库访问。', ['在 GitCode 注册 OAuth 应用，向管理员确认申请的权限同时允许 Git HTTPS，而不只是平台 API。'], ['按应用实际端点、范围和 Git 认证方式填写。如果 OAuth 只支持 API，请选 GitCode 访问令牌入口，并单独验收。'], [['GitCode OAuth 说明','https://docs.gitcode.com/docs/apis/oauth/']]),
  oauth2git:oauth('连接支持 OAuth2 的其他 HTTPS Git 服务。', ['向管理员确认允许 Git HTTPS 的 OAuth 应用、客户端编号、授予的 Git 范围和认证方式。'], ['填写 Git 服务 HTTPS 地址及应用提供的授权和令牌地址；自定义端点需与 Git 站点同源，不能用来连接无关站点。']),
  vaultdyn:{
    summary:'通过 Vault 或 OpenBao 给设备临时发放数据库、AWS 或 SSH 凭据。',
    prepare:['请 Vault / OpenBao 管理员准备独立的测试角色、短租期和专用令牌：只允许此角色签发与所需租约撤销，不使用 root 令牌。', '记录服务 HTTPS 地址、凭据引擎路径、角色名与类型。SSH 一次性密码还要准备管理员确认的固定目标 IP。'],
    configure:['将专用令牌保存到虎符，选择数据库、AWS、SSH 或管理员已配置的其他引擎。数据库并非直接填写数据库密码；AWS 也不是填主账号密钥。', '为一台已批准设备授权这个角色，独立选择签发和撤销；其他设备保持无权限。'],
    verify:['在批准设备完成最小只读操作：数据库查一行、AWS 查询调用者身份，或对固定试验主机做一次 SSH 登录。', '操作后核对虎符和上游的撤销记录。AWS 已发出的会话仍可能使用到过期，不能把租约撤销记录当作 AWS 立即失效。'],
    docs:[['Vault 凭据引擎','https://developer.hashicorp.com/vault/docs/secrets'],['OpenBao 凭据引擎','https://openbao.org/docs/secrets/']],
  },
  npm:pkg('连接 npm 软件包仓库。', ['在 npm 网站的 Access Tokens（访问令牌）中创建颗粒化令牌，只允许读取目标包；自建 npm 仓库请使用该实例签发的令牌。'], ['官方仓库可保留默认网址。只填令牌，不填 npm 登录密码。设备权限指定精确包名，例如 @team/demo，先只勾安装。'], '已批准设备通过虎符用全新 npm 缓存安装指定版本的私有测试包。发布另需上游写权限、虎符发布授权及本次发布确认。', [['npm 访问令牌','https://docs.npmjs.com/about-access-tokens/']]),
  'registry:pypi':pkg('连接 Python 软件包仓库。', ['公开 PyPI 可用 pip 直接安装。若要通过虎符访问私有 Python 镜像，请向镜像管理员申请指定项目的只读令牌；不要把 PyPI 发布令牌当成私有读取令牌。'], ['平台网址填镜像 HTTPS 基础地址，不追加 /simple。设备权限填项目名，例如 hufu-example，先允许运行 pip 下载。'], '在已批准设备通过虎符且禁用缓存，获取指定私有测试项目的 wheel。发布另需该仓库支持，不能从读取成功推断。', [['PyPI 帮助','https://pypi.org/help/']]),
  'registry:cargo':pkg('连接 crates.io 或私有 Rust 包仓库。', ['公开 crates 可直接下载。私有仓库在其账号或管理员处取得只读令牌，并核对稀疏索引根地址。'], ['官方索引默认已填。私有索引与归档路径需符合部署约定；设备按每个具体 crate 单独授权，不授通配。'], '在空缓存的已批准设备通过虎符运行 Cargo 获取测试 crate；有多个依赖时各自授权。发布需另行申请。', [['Cargo 仓库认证','https://doc.rust-lang.org/cargo/reference/registry-authentication.html']]),
  'registry:maven':pkg('连接 Java 的 Maven 软件仓库。', ['公开 Maven Central 可以直接读取。私有 Nexus、Artifactory 等请向管理员取得指定 Maven 仓库的 HTTPS 地址与只读令牌。'], ['使用提供 Maven 仓库内容的地址，不填管理后台；设备权限仅给指定构件，填 groupId:artifactId。', basicRegistry], '用无缓存的已批准设备通过虎符读取测试构件，核对实际版本和构件内容。发布需在目标实例另验。', [['Maven 仓库配置','https://maven.apache.org/guides/introduction/introduction-to-repositories.html']]),
  'registry:nuget':pkg('连接 .NET 的 NuGet 软件仓库。', ['公开 NuGet.org 可以直接读取。私有包请向管理员取得支持读取的令牌和 NuGet V3 源；发布 API Key 不等于私有读取凭据。'], ['确认私有源提供 V3 服务发现与包下载；在设备权限填精确包 ID。', basicRegistry], '已批准设备通过虎符验证获取指定包的版本和内容。目标实例的其他接口或原生客户端发布 不因读取通过而视为已验证。', [['NuGet V3 API','https://learn.microsoft.com/en-us/nuget/api/overview']]),
  'registry:gems':pkg('连接 Ruby 的 RubyGems 软件仓库。', ['公开 RubyGems 可以直接下载。私有仓库请向管理员申请支持包读取的专用令牌，确认其仓库地址。'], ['设备只允许测试 gem 的精确名称，先只勾下载。', basicRegistry], '以已批准设备经虎符读取该测试 gem；原生发布需另验，不把 API Key 保存或网页状态当成发布通过。', [['RubyGems 使用指南','https://guides.rubygems.org/']]),
  'registry:composer':pkg('连接 PHP 的 Composer 软件仓库（仅读取）。', ['公开 Packagist 可直接下载。私有 Composer 仓库请从组织管理员取得只读令牌与实际 HTTPS 仓库地址。'], ['设备权限填 vendor/package。确认授权包的元数据与归档地址符合私有仓库约定，只授予读取。'], '从已批准设备通过虎符读取指定私有测试包的元数据，并单独确认包文件下载走的是预期仓库；当前不支持通过此入口发布。', [['Composer 仓库说明','https://getcomposer.org/doc/05-repositories.md']]),
  'registry:hex':pkg('连接 Elixir / Erlang 的 Hex 软件仓库（仅读取）。', ['公开 Hex 包可直接读取；私有组织请向管理员取得它自己的仓库 HTTPS 地址和专用只读令牌。'], ['设备权限只填确定存在的测试软件包名。不依赖列出私有组织里的所有包。'], '用一台获准设备通过虎符读取指定软件包；不以全局索引或发布作为本入口的验收。', [['Hex 私有包指南','https://hex.pm/docs/private']]),
  'registry:huggingface':model('连接 Hugging Face，按文件下载模型。','Hugging Face','账号设置的 Access Tokens',[['Hugging Face 访问令牌','https://huggingface.co/docs/hub/security-tokens']]),
  'registry:modelscope':model('连接 ModelScope 魔搭，按文件下载模型。','魔搭社区','个人设置的访问令牌页面',[['ModelScope 官方文档','https://modelscope.cn/docs/']]),
  'docker-hub':oci('从 Docker Hub 拉取镜像，也可接入账号能访问的私有镜像。', ['在 Docker Hub 的账号安全设置准备用户名和只读访问令牌；只拉公开镜像不需要账号令牌。'], ['仓库地址已填好。允许虎符仅向 auth.docker.io 换取短期访问凭据，不能添加其他登录主机。'], '组织/镜像（官方镜像用 library/镜像）', [['Docker Hub 访问令牌','https://docs.docker.com/security/access-tokens/personal-access-tokens/']]),
  ghcr:oci('连接 GitHub 的容器镜像仓库 GHCR；它不是 GitHub 代码仓库。', ['在 GitHub 开发者设置准备可读此私有包的 classic 访问令牌，先选 read:packages。组织启用单点登录时按其要求批准；公开镜像可跳过令牌。'], ['保留预填的 ghcr.io 地址，不需要填写额外的登录服务主机。'], '所有者/镜像', [['GitHub 容器仓库说明','https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry']]),
  'docker-custom':oci('连接组织自己的镜像仓库或商业镜像服务。', ['向仓库管理员取得 Registry 的 HTTPS 地址、账号与只读令牌；如仓库使用独立登录服务，也请管理员核对它的准确主机名。'], ['填写实际镜像服务地址。仅当上游明确使用独立认证主机才填此项，只填主机或主机:端口，不填网址、路径或通配符。'], '镜像仓库要求的完整命名空间/镜像', [['OCI 镜像仓库规范','https://github.com/opencontainers/distribution-spec']]),
};

export function wizardGuide(choice) {
  return choice && Object.hasOwn(guides, choice.id) ? guides[choice.id] : null;
}
