# 实机验收：Vault / OpenBao 动态凭据

目标：用已批准的虎符设备，分别通过真实 PostgreSQL、SSH 登录与 AWS STS 验证角色、权限和撤销行为。用隔离测试环境，记录虎符、Vault/OpenBao、客户端版本及实际退出码。日志只记角色、脱敏请求 ID、状态与时间；不录制密码、OTP、AWS 临时密钥或 Vault lease ID。

## 初始化

1. 在隔离实验环境运行 TLS Vault/OpenBao，使用受客户端与虎符服务器信任的 CA。生产环境不使用 dev/root token、HTTP 或跳过证书验证。分别使用独立 mount/角色 `hufu-db/readonly`、`hufu-ssh/otp-check`、`hufu-aws/read-check`。如果使用 Vault Enterprise 命名空间，确认 Provider 的 `namespace` 与引擎和 token 一致。
2. 管理员为每个 Provider 创建专用 Vault token，禁用 default policy，不给 root 或 mount 管理权限。数据库角色 `path "hufu-db/creds/readonly" { capabilities = ["read"] }`；SSH 角色 `path "hufu-ssh/creds/otp-check" { capabilities = ["update"] }`；AWS 角色 `path "hufu-aws/sts/read-check" { capabilities = ["update"] }`。每个 token 还需 `path "sys/leases/revoke" { capabilities = ["update"] }`。虎符通过 POST JSON 传入服务端已存的 lease ID、同步撤销；Vault 此 ACL **不能按请求体中的 lease ID 限定角色**，应在独立 Vault 实例或隔离命名空间中验收，不把此 token 给设备。
3. 在管理台添加三项 `vaultdyn` 平台，填 TLS 地址和各自专用 token。配置示例（将 SSH IP 替换成测试机实际地址；Vault 的 AWS 角色应允许相同租期）：

   - PostgreSQL：`{"mount":"hufu-db","role":"readonly","engine":"database","max_ttl_sec":300}`
   - SSH OTP：`{"mount":"hufu-ssh","role":"otp-check","engine":"ssh","ssh_target_ip":"192.0.2.10","max_ttl_sec":120}`
   - AWS STS：`{"mount":"hufu-aws","role":"read-check","engine":"aws","max_ttl_sec":900}`

4. 将设备批准为 active。对每个 Provider 按 UUID 添加 `vault_lease` 策略，资源精确填写对应角色 `readonly`、`otp-check` 或 `read-check`，勾选 `vault:lease_issue` 和 `vault:lease_revoke`；策略最大租期不得小于上游实际租期。使用另一个已批准但未获授权的设备，验证相同请求被拒且 Vault 没有签发。再用缺少撤销权限的设备测试 `lease exec` 失败且任务没有执行。不要用通配策略代替验收。
5. 设定 `HUFU_SERVER` 为已信任并完成绑定的隧道地址，`DB_PROVIDER`、`SSH_PROVIDER`、`AWS_PROVIDER` 分别为平台 UUID。以下命令以 POSIX Shell 和本机二进制为例；按需在 `hufu` 后加该设备常用全局参数（如 `--data-dir`）。

## PostgreSQL：验证实际登录、只读授权与即时撤销

在实验数据库预建 `acceptance.probe` 并插入一行，明确 `REVOKE ALL … FROM PUBLIC`，仅向 NOLOGIN 组 `hufu_acceptance_reader` 授予 schema USAGE 和该表 SELECT。Vault 专用数据库账户需要能创建/撤销动态登录角色并授予该组，不使用生产超级用户。引擎连接用受信 TLS（例如 `sslmode=verify-full`）；数据库密码通过安全终端录入，不放入命令历史。角色示例（`VAULT_CLI=vault` 或 `bao`）：

```sh
"$VAULT_CLI" secrets enable -path=hufu-db -default-lease-ttl=5m -max-lease-ttl=5m database
# 先配置 hufu-db/config/acceptance，plugin_name=postgresql-database-plugin，
# allowed_roles=readonly，连接、专用账号及密码按官方插件设置。
"$VAULT_CLI" write hufu-db/roles/readonly db_name=acceptance default_ttl=5m max_ttl=5m \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT hufu_acceptance_reader TO \"{{name}}\";"
```

设置 `DB_HOST`、`DB_NAME`、`PGSSLROOTCERT`；使用以下客户端命令：

```sh
PGSSLMODE=verify-full hufu --server "$HUFU_SERVER" lease exec --provider "$DB_PROVIDER" -- \
  psql -X -w -h "$DB_HOST" -d "$DB_NAME" -v ON_ERROR_STOP=1 -Atc 'SELECT 1 FROM acceptance.probe LIMIT 1'
PGSSLMODE=verify-full hufu --server "$HUFU_SERVER" lease exec --provider "$DB_PROVIDER" -- \
  psql -X -w -h "$DB_HOST" -d "$DB_NAME" -v ON_ERROR_STOP=1 -c 'BEGIN; UPDATE acceptance.probe SET id=id; ROLLBACK;'
```

通过标准：前者输出 `1`；后者报权限不足并非零退出，即使配置意外允许写入也在事务中回滚。两次执行后都应在 Vault 审计见到撤销。另用 `lease issue/revoke`（见下）和不打印秘密的可信读取器：根据 JSON 设置 `PGUSER/PGPASSWORD`，撤销前连接成功，撤销后相同凭据建立**新连接**失败；不要把已建立会话会自动断开当成验收条件。

## SSH：验证 OTP 只能使用一次且固定目标

在隔离测试 VM 安装系统 sshd、PAM 和官方 `vault-ssh-helper`，按官方步骤配置 helper 的 TLS、引擎 mountPoint 和 PAM 验证，保留独立控制台及正常管理通道。预先建立低权限 `hufu-otp` 账户和已核验主机密钥的 known_hosts，不关闭证书、主机密钥或 SELinux 校验来绕过故障。

```sh
"$VAULT_CLI" secrets enable -path=hufu-ssh -default-lease-ttl=2m -max-lease-ttl=2m ssh
"$VAULT_CLI" write hufu-ssh/roles/otp-check key_type=otp default_user=hufu-otp \
  cidr_list="${SSH_TEST_IP}/32"
hufu --server "$HUFU_SERVER" lease exec --provider "$SSH_PROVIDER" -- \
  sh -eu -c 'export SSHPASS="$HUFU_SSH_OTP"; exec sshpass -e ssh -o StrictHostKeyChecking=yes -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive -o NumberOfPasswordPrompts=1 -l "$HUFU_LEASE_USERNAME" "$1" id -un' \
  sh "$SSH_TEST_IP"
```

通过标准：得到 `hufu-otp`，无密码输出。用可信 harness 在同一个 `lease exec` 子进程内对同一机器顺序运行两次相同 SSH 调用（每次新连接，不启用连接复用）；第二次应失败。另签发一张未使用的 OTP，先撤销再尝试登录，应失败。测试另外一台隔离机之前先确认其角色确实未授权；不要向无关主机发送任何 OTP。Provider 的目标只能由管理员以固定 IP 配置，客户端不传目标 IP 给签发接口。不测试 SSH CA/证书模式。

## AWS STS：验证 AWS CLI 真正使用临时会话

使用隔离 AWS 账户；给 Vault 执行身份仅对一个指定 IAM role 的 `sts:AssumeRole`，目标 role 信任该身份。该目标 role 仅能读取专用测试桶位置，不允许写入或访问其他桶。按官方指南为 Vault AWS 引擎配置认证，不把主账号密钥写到脚本或历史。配置单一角色 ARN，确保客户端无需传 ARN；将角色时长及虎符策略上限匹配 AWS 的最短会话要求。

```sh
"$VAULT_CLI" secrets enable -path=hufu-aws aws
"$VAULT_CLI" write hufu-aws/roles/read-check credential_type=assumed_role \
  role_arns="$AWS_TEST_ROLE_ARN" default_sts_ttl=15m max_sts_ttl=15m
AWS_EC2_METADATA_DISABLED=true hufu --server "$HUFU_SERVER" lease exec --provider "$AWS_PROVIDER" -- \
  aws --no-cli-pager --region "$AWS_REGION" sts get-caller-identity --query Arn --output text
AWS_EC2_METADATA_DISABLED=true hufu --server "$HUFU_SERVER" lease exec --provider "$AWS_PROVIDER" -- \
  aws --no-cli-pager --region "$AWS_REGION" s3api get-bucket-location --bucket "$ALLOWED_TEST_BUCKET"
AWS_EC2_METADATA_DISABLED=true hufu --server "$HUFU_SERVER" lease exec --provider "$AWS_PROVIDER" -- \
  aws --no-cli-pager --region "$AWS_REGION" s3api get-bucket-location --bucket "$DENIED_TEST_BUCKET"
```

通过标准：身份 ARN 对应专用 assumed-role；已授权测试桶成功；同账户另一存在但未经授权的测试桶返回 `AccessDenied`，不接受 DNS、TLS 或桶不存在作为权限验证。撤销虎符/Vault 租约与使 AWS 已签发会话立即失效是不同的：AWS STS 会话可能仍可使用至过期；验收分别记录控制面撤销成功与 AWS 会话过期后拒绝。不要为了通过单会话测试对生产角色执行影响其他会话的批量撤销。STS 模拟器可以验证 CLI 请求和环境注入，不能替代真实 IAM 权限和到期验收。

## 进程生命周期与显式撤销

- `lease exec` 只把短期凭据传给其子进程，不建立凭据文件，不修改父环境。通过正常退出、给定不存在的可执行文件、任务故意返回非零、向运行中的任务发送 SIGINT 四条路径验证；不存在的可执行文件应在签发前失败；其余每条已签发租约都应撤销，检查任务退出状态和服务端/Vault 审计。不要把 `env`、`printenv`、`set -x` 或调试导出放进任务。故障测试在实验环境调度开启：让撤销端点暂时不可达，确认数据库显示待撤销且恢复后完成重试。骤然断网导致从未提交撤销时，以短 TTL 为最后限制。
- 显式撤销单独测试：`lease issue` 的 JSON 文件是真正凭据，普通情况下优先运行 `lease exec`。仅在测试时使用操作者专有的临时目录（若可用，选择内存文件系统），关闭终端录制，验证文件权限为 0600、再次使用相同路径不会覆盖。读取 `credential_id` 不读取/打印 `password` 或 `token`。

```sh
umask 077
d=$(mktemp -d)
trap 'rm -f "$d/lease.json"; rmdir "$d"' EXIT
hufu --server "$HUFU_SERVER" lease issue --provider "$DB_PROVIDER" --json --out "$d/lease.json"
id=$(jq -er .credential_id "$d/lease.json")
hufu --server "$HUFU_SERVER" lease revoke --provider "$DB_PROVIDER" --credential "$id"
```

- 用不同设备、不同 Provider 的相同凭据 ID 尝试撤销，应拒绝。停止 SSH/DB/模拟器和撤掉专用 Vault token、测试角色前确认已撤销所有测试租约。归档只含不敏感的状态、时间和相关测试版本，标明真实上游、真实客户端＋模拟上游或仅配置检查三类。

参考：[OpenBao PostgreSQL 引擎](https://openbao.org/docs/secrets/databases/postgresql/)、[Vault SSH OTP 配置](https://developer.hashicorp.com/vault/docs/secrets/ssh/one-time-ssh-passwords)、[Vault AWS API](https://developer.hashicorp.com/vault/api-docs/secret/aws)。

## 本仓库的自动回归入口

在具有 Go、Git、npm、Python 3、libpq、AWS CLI 及实验二进制的 Linux 测试机，从仓库根目录运行。PostgreSQL 的 `initdb` 不能用 root 启动；二进制和库须与本机兼容。下列的回环版 dev 进程仅作为隔离的自动化测试，不替代前面的实际 SSH 登录和真实 AWS 账户验收。

```sh
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
HUFU_RUN_CLI_E2E=1 HUFU_CLI_E2E_HEADLESS=1 HUFU_RUN_NATIVE_AWS_E2E=1 \
HUFU_OPENBAO_E2E_BIN=/absolute/path/to/bao \
HUFU_POSTGRES_E2E_BIN=/absolute/path/to/postgres/bin \
go test ./internal/runtime -run '^TestRealCLIBindApproveAndProxy$' -count=1 -v
```

要换成 HashiCorp Vault，取消 `HUFU_OPENBAO_E2E_BIN` 并设置 `HUFU_VAULT_E2E_BIN=/absolute/path/to/vault`。若 npm 在 CI 环境为遗留的 `npm_config_http_proxy` / `NPM_CONFIG_HTTP_PROXY` 生成警告，可先取消这两项变量；无需删除组织级代理设置。运行结果分别检查：

- `REAL POSTGRES E2E PASS`：真实 Vault/OpenBao 和 PostgreSQL，实际数据库连接、查询、撤销后新登录拒绝。
- `Real HashiCorp Vault: native Hufu CLI obtained an SSH OTP` 或 `Real OpenBao: native Hufu CLI obtained an SSH OTP`：真实密钥引擎中的 OTP 签发及验证接口拒绝被撤销 OTP，不等同于真实 sshd/PAM 登录。
- `AWS NATIVE CLI E2E PASS`：真实 AWS CLI 使用合成的临时凭据向回环 STS 发请求，子进程退出后租约同步撤销。不连接 AWS 服务。
