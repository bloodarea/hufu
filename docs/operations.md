# Hufu 运维手册（备份、恢复、KEK 轮换、升级、锁）

本文件面向**运维操作者**，只描述已经在代码中实现并可复跑的行为。所有命令都以
`hufud`（服务端二进制）为入口；`--database` 未显式给出时使用配置解析出的数据库路径
（`HUFU_DATABASE_PATH`，否则 `<HUFU_DATA_DIR>/hufu.db`）。

> 安全前提：数据库里保存的是**信封加密**后的上游凭据、TOTP 种子与可回收的管理员
> 密码副本。备份文件本身与数据库等价，必须按同等级别保管（本命令产出的文件已是
> 仅所有者可读写）。任何命令都不会打印密钥材料。

---

## 1. 跨进程互斥锁（先读这一节）

daemon 与运维命令必须通过同一个锁文件 `<database>.hufu.lock` 互斥，否则「在线备份」
与「轮换」会互相撕裂 WAL。

| 角色 | 锁类型 | 说明 |
| --- | --- | --- |
| `hufud serve`（daemon） | **共享** | 启动即持有，进程退出自动释放 |
| `hufud db version` | 共享 | 可边跑边查 |
| `hufud db backup` | 共享 | 在线快照，允许 daemon 同时运行 |
| `hufud db restore` | **独占** | 等待 daemon 退出（`Shutdown` 释放共享锁后才继续） |
| `hufud db migrate` | **独占** | 等待 daemon 退出 |
| `hufud kek rotate` | **独占** | 等待 daemon 释放共享锁 |
| Windows 桌面「轮换密钥」 | **独占** | 排空并停止内置服务后尝试获取，遇到其他进程持锁则取消轮换并恢复服务 |

独占命令在 daemon 运行时不会失败退出，而是**等待**并在 stderr 打印
`hufud: waiting for the running Hufu service to release the database lock`；用
`Ctrl-C` 可中止等待。需要在脚本里快速失败时，请先把 daemon 停掉。

daemon 侧接线已生效：`runtime.open()` 在打开数据库之前取共享锁，`Shutdown` 在关闭
数据库之后释放（失败路径同样释放），因此独占命令确实会与运行中的服务互斥。

平台实现：Windows 用 `LockFileEx`（固定字节区间 `[0,1)`，共享/独占语义由
`LOCKFILE_EXCLUSIVE_LOCK` 决定），POSIX 用 `flock(2)` 的 `LOCK_SH`/`LOCK_EX`。
锁文件内容始终为空，**不要**手工删除它——删除不会破坏数据，但会让同时运行的进程
对着不同的 inode 上锁。

> 锁文件在数据库文件旁边，随数据库一起移动；还原/迁移到一个**新路径**时，新路径上会
> 生成自己的锁文件，这也是恢复流程要停掉旧服务的原因。锁的生命周期由操作系统持有，
> 进程被强杀时也会释放。

---

## 2. 查看版本

```sh
hufud db version
hufud db version --database /var/lib/hufu/hufu.db
```

输出示例：

```text
database: /var/lib/hufu/hufu.db
current schema version: 3
latest supported version: 3
pending migrations: 0
active KEK version: 2 (from meta_config)
```

- `current` 来自数据库头 `PRAGMA user_version`，`latest` 来自本二进制内置的迁移清单。
- `pending migrations` 为二者之差；`current > latest` 时输出 WARNING——这表示**二进制
  比数据库旧**，必须升级程序，绝不要执行「降级迁移」。
- `active KEK version` 来自 `meta_config.kek_active_version`；数据库从未轮换过时显示
  `not recorded`，此时运行时以 `HUFU_KEK_VERSION` 为准。
- 该命令只读打开数据库（`mode=ro` + `query_only`），不会创建或修改任何内容。

---

## 3. 备份

```sh
hufud db backup --output /backup/hufu-$(date -u +%Y%m%dT%H%M%SZ).db
```

- 通过 SQLite 在线备份 API 逐页复制，**包含 WAL 中尚未 checkpoint 的页**，因此可以在
  daemon 运行时执行。
- 目标与 `<目标>-wal`、`<目标>-shm`、`<目标>-journal`、`<目标>.hufu.lock` 任一存在即
  拒绝（exit code `4`），**永不覆盖**。
- 完整性：复制完成后会在暂存目录里强制 `journal_mode=DELETE` 并跑
  `PRAGMA integrity_check(1)`，通过后才以硬链接（不支持硬链接的文件系统回退为带检查
  的复制）发布到目标路径，避免「半个备份」出现在最终位置。
- 权限：暂存目录为 `0700`，文件为仅当前用户可访问；Windows 上是受保护 DACL。

自动备份：`hufud serve` 的启动路径（`sqlite.OpenRuntime`）在**检测到待应用迁移**时会
自动在数据库旁写出 `<db>.schema-v<N>-<纳秒>.backup`。手工 `db migrate` 不使用这条
隐式路径，而是用你显式给的 `--backup`。

---

## 4. 恢复（只恢复到新文件）

**恢复永不覆盖现有文件。** 这是刻意的：一次误敲 `--output` 就会毁掉唯一的生产库。

```sh
# 1) 停掉 daemon（独占锁需要它释放）
# 2) 恢复到全新文件
hufud db restore --backup /backup/hufu-20261203T120000Z.db --output /var/lib/hufu/hufu-restored.db
# 3) 校验恢复库
hufud db version --database /var/lib/hufu/hufu-restored.db
# 4) 确认无误后再切换：把旧库改名留档，把新库改成服务使用的路径
mv /var/lib/hufu/hufu.db /var/lib/hufu/hufu.db.before-restore
mv /var/lib/hufu/hufu-restored.db /var/lib/hufu/hufu.db
```

- `--output` 已存在时返回 exit code `4`，且不写一个字节。
- 快照损坏（非 SQLite 文件）时校验失败，**不会**在目标路径留下文件。
- 恢复的库与快照的 schema 版本一致；若快照版本低于当前二进制，按 §6 升级。

### 恢复演练（建议每月一次）

```sh
set -e
D=$(mktemp -d)
hufud db backup --output "$D/drill.db"
hufud db restore --backup "$D/drill.db" --output "$D/drill-restored.db"
hufud db version --database "$D/drill-restored.db"     # 应显示 pending migrations: 0
# 抽查业务数据（示例：审计行数不为 0）
sqlite3 "$D/drill-restored.db" 'select count(*) from audit_logs;'
rm -rf "$D"
```

演练要点：确认 `db version` 能读到**与生产一致**的 `current schema version` 与
`active KEK version`；确认 `audit_logs` 非空。演练产物用完即删，不要留在生产目录。

---

## 5. KEK 版本轮换

### Windows 桌面版

当「设置 → 安全」显示 KEK 来源为「本机受限文件」时，可以在同一页点击「轮换密钥」。
复核管理员密码后，桌面窗口保持打开，服务会停止接收新请求并排空现有连接。若仍有未过期的待审批设备，或另一个进程持有数据库锁，服务会恢复并在窗口中显示原因。

服务取得独占锁后，将轮换前快照写到数据目录下的 `kek-rotation-*/before-rotation.db`，再生成新的受限 KEK 文件。上游凭据、管理员密封数据以及活跃和待撤销的凭据句柄在同一事务中迁移，数据库同时记录新版本并追加审计。服务在原地址恢复，管理会话重新签发，设备可用原来的服务端身份重新连接。保留旧版 `kek-vN.bin`，轮换前的快照仍需要它。

桌面轮换要求管理入口监听在本机回环地址。浏览器模式、非回环管理入口或使用外部 KEK 的部署按下述 CLI 流程轮换。

### 5.1 CLI 前置条件（缺一不可）

1. **daemon 已停止**（独占锁）。
2. 当前版本的 KEK 仍可用（`HUFU_KEK_FILE` / 数据目录内的 `kek-vN.bin`，或显式
   `--old-key-file`）。
3. **新版本 KEK 已生成**：恰好 32 字节的原始密钥文件，通过 `--new-key-file` 传入。
   命令**不会**替你生成、不会猜测、不会复用旧密钥；缺少新材料直接报错并提示先配置新
   key 后重启。
4. **没有未过期且状态为 `pending` 的设备绑定请求**。原因：绑定码只以
   `HMAC-SHA256(HKDF(active KEK, "hufu/bind-code/v1"), code)` 落库，明文码从不保存，
   KEK 版本一变，该 HMAC 就永远无法重算。存在这样的请求时命令返回
   `pending_bindings_require_resolution`（exit code `5`），请先
   `hufud admin device approve|reject <code>` 或等它过期。

### 5.2 执行

**新版本密钥文件的两种合法位置**（二选一，命令与守护进程都认）：

1. 用 `HUFU_KEK_FILE` 指定任意路径（服务与命令都读同一环境变量）；或
2. **放在数据目录**并命名为 `kek-vN.bin`（N 为目标版本，例如 `kek-v2.bin`）。

命名规则与自动生成的行为，逐条说明：

| 情况 | 守护进程行为 |
| --- | --- |
| 数据目录里没有 `kek-v1.bin`，且无其它 key 来源 | **首次启动自动生成** `kek-v1.bin`（32 字节随机、owner-only），随后一直复用 |
| 已有 `kek-v1.bin` | 读取复用；权限被放宽或长度不对 → **启动失败**，不会替换 |
| 数据库记录过 `kek_active_version = N`（N>1），且存在 `kek-vN.bin` | 读取该文件 |
| 数据库记录过 `kek_active_version = N`（N>1），但 `kek-vN.bin` 缺失 | **启动失败**（`KEK source cannot serve the database's active version`）；**绝不会**新建随机密钥冒充——那会让整库密文再也打不开 |

> `hufud kek rotate` **不会替你写** `kek-vN.bin`：它只读取 `--new-key-file` 指向的
> 32 字节文件并完成重包。要让守护进程下次能启动，轮换前就把该文件放到
> `<数据目录>/kek-vN.bin`（或让 `HUFU_KEK_FILE` 指向它）。

```powershell
# 生成新密钥（PowerShell；不要用 echo/重定向留下可读副本）
$k = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($k)
# 直接写到最终位置：数据目录内的 kek-v2.bin，重启即可被守护进程拾取
[IO.File]::WriteAllBytes("C:\hufu\kek-v2.bin", $k)
icacls C:\\hufu\\kek-v2.key /inheritance:r /grant:r "$($env:USERNAME):(F)"
```

```sh
# 方式 A：密钥文件放在数据目录并命名为 kek-v2.bin（推荐，重启即可用）
#         --new-key-file 指向的就是这个最终位置；命令不会替你搬文件
hufud kek rotate \
  --backup /backup/hufu-before-kek-v2.db \
  --to-version 2 \
  --new-key-file /var/lib/hufu/kek-v2.bin \
  --old-key-file /etc/hufu/kek-v1.key

# 方式 B：用 HUFU_KEK_FILE 指向新文件（服务与命令共用同一变量）
HUFU_KEK_FILE=/etc/hufu/kek-v2.key hufud kek rotate \
  --backup /backup/hufu-before-kek-v2.db \
  --to-version 2 \
  --new-key-file /etc/hufu/kek-v2.key \
  --old-key-file /etc/hufu/kek-v1.key
```

`--old-key-file` 只在「配置源已经指向新版本」时才需要；否则命令直接用当前配置的
key 来源（并钉在当前权威版本）去解密。

成功输出：

```text
pre-rotation snapshot: /backup/hufu-before-kek-v2.db
KEK rotated v1 -> v2: providers=3 totp_seals=1 login_seals=1 short_handles=0
现在请把 HUFU_KEK_VERSION 设为 2 并配置对应版本的 key，然后重启服务。审计已写入 admin.kek_rotated。
```

### 5.3 它到底做了什么（单事务）

1. 检查 pending 绑定（见上）。
2. 读 `meta_config.kek_active_version`（缺省视为 `1`），拒绝同版本与降级。
3. 读三处信封：
   - `providers`（`dek_wrapped`/`secrets_ciphertext`，AAD=`hufu/v1|providers|<id>|<id>|credential|kek_v<N>`）；
   - `admin_auth.totp_secret_ciphertext`（AAD=`...|admin_auth|<username>|admin|totp|kek_v<N>`）；
   - `admin_password_login.password_ciphertext`（AAD=`...|admin_auth|<username>|admin|password|kek_v<N>`）。
4. 逐条解密→用新 KEK 重包/重封（新 DEK、新 nonce），**AAD 保留每行自己的
   principal 与 purpose，只把末尾的 `kek_v<N>` 换成新版本**。
5. `meta_config.kek_active_version` 更新为新版本，同一事务写入审计
   `admin.kek_rotated`（reason 只含计数，不含任何密钥材料）。
6. 提交。**任何一步失败都整体回滚**，数据库逐字节保持原样，既不会出现半新半旧密文，
   也不会落下权威行或审计行。

`active_credentials_left_behind`：短票 handle 的密文行数（它们随自身生命周期回收，
不参与 KEK 轮换）。该计数大于 0 时说明仍有短期凭据在旧版本下加密，属于正常状态。

### 5.4 轮换后重启（权威版本在数据库里）

轮换完成后，**数据库是权威**：

- daemon 启动时读取 `meta_config.kek_active_version`；
- 若它与 `HUFU_KEK_VERSION` 冲突，**以数据库为准**；
- 但外部 key 来源（`HUFU_KEK_FILE` / `HUFU_KEK`）是**版本钉死**的。若它仍指向旧版本
  材料，启动会被拒绝（`ErrKEKVersionConflict`），提示你把 `HUFU_KEK_VERSION` 设为
  数据库记录的版本并配置对应 key 后重启——**绝不会静默用旧 KEK 解密**。

因此标准动作是：

1. 把新密钥放到守护进程能取到的位置：`HUFU_KEK_FILE` 指向新文件，**或**放进数据目录
   并命名为 `kek-v2.bin`（见 §5.2）。
2. 把 `HUFU_KEK_VERSION` 设为 `2`（与数据库记录的权威版本一致）。
3. 启动 `hufud serve`，用控制台登录一次验证 TOTP 与（若有）密码登录仍可用。

若第 1 步漏掉，启动会以 `KEK source cannot serve the database's active version` 失败
——**这是设计如此**：守护进程绝不会为已轮换的版本临时新建一把随机密钥。

### 5.5 失败恢复

| 现象 | 处置 |
| --- | --- |
| exit `5` / `pending_bindings_require_resolution` | 先 approve/reject 该绑定请求，或等 `expires_at` 过期；再轮换 |
| `旧版本密钥不可用` | 用 `--old-key-file` 显式提供当前版本的 32 字节密钥文件 |
| `新密钥与当前版本密钥相同` | 重新生成真正的随机 32 字节密钥 |
| `轮换失败（数据库已回滚到原状）` | 数据库未变。用 `--backup` 产出的快照对照，修复密钥材料后重试 |
| 轮换成功但 daemon 起不来 | 见 §5.4：把 `HUFU_KEK_VERSION` 与 key 文件都指向新版本；**不要**试图把 `kek_active_version` 改回旧值 |
| 需要真正回退 | 停服务 → `hufud db restore --backup <轮换前快照> --output <新路径>` 校验通过后替换数据库 → 用旧 `HUFU_KEK_VERSION` 与旧 key 启动。旧 KEK 在新库上不可用，因为新库只认旧版本 |

> 旧版本的 KEK **不要立即销毁**：先保留一份离线副本，直到确认新版本下所有登录与
> 上游凭据调用都正常（建议观察一个完整运维周期）。

### 5.6 可选：Vault KV v2 凭据后端

`vault_kv` 只替换 Provider **敏感凭据**的存取，设备、ACL、审计与凭据生命周期仍留在
SQLite。要启用，设置三个环境变量并重启 daemon：

```sh
HUFU_VAULT_KV_ADDR=https://vault.example.com:8200   # 必须是 https
HUFU_VAULT_KV_MOUNT=secret                          # KV v2 挂载名
HUFU_VAULT_KV_TOKEN=<有读写权限的受限 token>
```

未配置时，任何声明 `secret_backend = 'vault_kv'` 的 Provider 都会**直接失败**，
不会回退到本地信封——静默降级到明文或另一份存储比不可用更危险。

> 迁移是有意不进控制台的：设计要求走显式导出/校验/备份/回滚，不提供一键切换。
> 手工迁移时务必保留迁移前的 `hufu.db` 快照与对应 KEK。

---

## 6. 升级（schema 迁移）

```sh
# 1) 停 daemon（独占锁）
# 2) 升级前快照（命令强制要求，除非 --force）
hufud db migrate --backup /backup/hufu-before-upgrade.db
# 3) 输出：先打印 pre-upgrade snapshot，再打印 migrated schema 3 -> 4
```

- 迁移在**单个事务**内应用全部待执行迁移，失败即回滚，数据库保持原状。
- 迁移成功前后都会打印 schema 版本，便于与 `schema_migrations` 记录核对。
- `--force` 只是为了跳过快照，**不建议**在生产使用。
- 若 `db version` 报 `current > latest`，说明二进制落后于数据库：升级二进制，不要迁移。
- 迁移后启动 daemon，观察审计日志与登录是否正常。

回滚：用 `--backup` 产出的快照 `db restore` 到新文件并按 §4 替换。SQLite 不支持
「逆向迁移」，所以**回滚 = 换回旧库 + 换回旧二进制**。

---

## 7. 运行时接线点（给代码维护者）

`hufud` 新增两个命令树，注册在 `cmd/hufud/main.go`：

```go
root.AddCommand(newDBCommand(), newKEKCommand())
```

运行时接线（`internal/runtime/runtime.go` 由主代理维护，此处只记录契约与现状）：

1. **版本权威 —— 已接线。** `open()` 在解锁 KEK 之前调用
   `runtime.ResolveKEKAuthority(ctx, cfg)`（实现见 `internal/runtime/kek_authority.go`），
   用返回的版本覆盖 `cfg.KEKVersion` 并以返回的 provider 取键，因此轮换后
   `HUFU_KEK_VERSION` 落后也不会用退役密钥解密；`bind.NewService` 拿到的也是同一版本，
   绑定码 pepper 与权威版本一致。
2. **共享锁 —— 已接线。** `open()` 在打开数据库之前取共享锁
   ```go
   dbLock, err := sqlite.Acquire(ctx, cfg.DatabasePath, sqlite.LockShared)
   db, err := sqlite.OpenRuntime(ctx, cfg.DatabasePath)
   ```
   失败路径立即 `Release`；`shutdown` 在关闭数据库之后 `lock.Release()`，两者顺序保证
   独占命令不会看到「数据库已关但锁还在」。`internal/runtime/db_lock_test.go` 覆盖了
   「服务运行期间独占锁被拒」与「Shutdown 后可独占」两条不变量。

因此运维命令与 daemon 的互斥已经是**代码保证**，不再依赖操作者记得先停机；§1 表格里的
「必须停 daemon」现在读作「独占命令会等待 daemon 退出」。

---

## 7.1 容器 / systemd 部署：不需要预置 KEK

首次启动**不需要**预先准备 KEK 文件。没有 `HUFU_KEK_FILE` / `HUFU_KEK` 时，守护进程
会在数据目录按 §5.2 的规则**自动生成** `kek-v1.bin`（32 字节随机、仅所有者可访问），
平台无法施加该权限策略时**启动失败**而不是退化成明文密钥。

因此部署时只需保证两件事：

1. **数据目录持久化且权限收紧**：容器用命名卷或只属于该服务的 hostPath；systemd 用
   `StateDirectory=hufu` 之类的机制让目录归服务用户所有。
2. **把数据目录和 `kek-vN.bin` 一起备份**：KEK 文件就是解密整库的钥匙，丢了它，数据库
   备份也只是密文。数据库备份（§3）与 KEK 文件必须分开存放、同时可恢复。

容器示例（要点在卷与用户，不在镜像）：

```yaml
services:
  hufud:
    image: hufu/hufud:latest
    user: "10001:10001"
    volumes:
      - hufu-data:/var/lib/hufu        # 数据目录 + kek-v1.bin 都在这里
    environment:
      HUFU_DATA_DIR: /var/lib/hufu
      HUFU_ADMIN_ADDR: 127.0.0.1:8443
      HUFU_TUNNEL_ADDR: 0.0.0.0:9443   # 默认 :443 需要特权，容器里请显式指定
```

systemd 示例：

```ini
[Service]
User=hufu
StateDirectory=hufu
Environment=HUFU_DATA_DIR=/var/lib/hufu
ExecStart=/usr/local/bin/hufud serve --web
```

> 升级/迁移时不要重建数据目录：`kek-v1.bin` 一旦丢失，已加密的凭据与管理员密文就
> 不可恢复。

## 8. 退出码

| 码 | 含义 | 典型命令 |
| --- | --- | --- |
| `0` | 成功 | 全部 |
| `1` | 一般失败 | 备份/恢复/迁移/轮换过程中的 IO 或加密错误 |
| `2` | 用法错误（缺参数、参数矛盾） | 缺 `--output`、`--to-version` 不大于当前版本 |
| `3` | 锁被占用 | `db restore`/`db migrate`/`kek rotate` 遇到运行中的 daemon（仅非阻塞探测时） |
| `4` | 目标已存在，拒绝覆盖 | `db backup`/`db restore`/`db migrate --backup` |
| `5` | 存在未过期的 pending 绑定 | `kek rotate` |

脚本示例：

```sh
hufud db backup --output /backup/snap.db || case $? in
  4) echo "备份目标已存在，换一个文件名" >&2 ;;
  *) echo "备份失败" >&2 ;;
esac
```

---

## 9. 快速检查清单

- [ ] 每次升级前有 `--backup` 快照，且 `db version --database <快照>` 能读到预期版本
- [ ] 恢复只写新文件，切换前用 `db version` 校验
- [ ] KEK 轮换前确认无 pending 绑定请求
- [ ] 轮换后 `HUFU_KEK_VERSION` 与 key 文件都指向新版本
- [ ] 旧 KEK 离线副本至少保留一个运维周期
- [ ] 每月做一次 §4 的恢复演练
