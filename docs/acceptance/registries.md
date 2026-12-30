# PyPI、Cargo、OCI 真机验收

以下命令在**已绑定并审批的测试设备**上运行。服务器、客户端用同一待交付版本。控制台新建专用 `registry` provider；凭据只在控制台写入，不放进终端参数、截图或日志。每次仅授权表中资源的精确名字，路由模式选 `proxy`。另备一个同一上游确实存在、但未授权的资源做拒绝对照（不要把 404 当成权限测试通过）。默认只授读、不开 `--allow-publish`，且不得为了测试放宽 HTTPS、绑定非回环地址或授通配符。命令示例为 POSIX shell；OCI 需要 `jq` 和 `regctl`。

| 服务 | Provider 设置 | 精确资源及默认权限 | 可选写权限 |
| --- | --- | --- | --- |
| PyPI / 私有镜像 | Driver `pypi`；公用 PyPI 基址 `https://pypi.org`（不附加 `/simple`）；自建镜像填挂载根地址，读取须支持 Simple API 和 wheel 下载，私有读取用服务端 Bearer 凭据。 | 规范化项目名，例如 `hufu-fixture`；`pypi:fetch` | 同一项目的 `pypi:publish`；镜像须支持 legacy upload，写入用服务端 Basic |
| crates.io / 私有镜像 | Driver `cargo`；公开稀疏根地址 `https://index.crates.io`，归档固定走 `static.crates.io`，不携带索引凭据；自建镜像须在同一基址提供索引和 `/crates/{crate}/{crate}-{version}.crate`。 | 每个 crate 的精确名称；`cargo:fetch`。验证带依赖项目时，锁文件里的每个 crate 单独授权。 | 要发布的专用 crate 的 `cargo:publish`；使用该 crate 的受限 upstream token |
| Docker Hub | Driver `oci`；基址 `https://registry-1.docker.io`，token hosts 仅加 `auth.docker.io`；公开匿名模式留空凭据，私库使用专用账号名及 PAT。 | `组织/仓库`（官方镜像使用 `library/镜像`）；`oci:pull` | 同一仓库的 `oci:push`；匿名 provider 不允许写 |
| GHCR | Driver `oci`；基址 `https://ghcr.io`，正常不需加跨域 token host；私库的专用账号和凭据须可访问该包。 | `所有者/镜像`，不含 host、tag 或 digest；`oci:pull` | 同一仓库的 `oci:push`；账号在 GHCR 也必须有写权限 |

## PyPI：原生 pip

在干净的终端中，用测试用虚拟环境里的 `pip`（或 PATH 中的 venv pip）。设置 provider ID、受控项目及已知版本；选用不含依赖的测试 wheel。禁用 pip 本地配置与备用索引，避免直接下载造成假通过：

```sh
env -u PIP_EXTRA_INDEX_URL -u PIP_FIND_LINKS -u PIP_NO_INDEX \
  PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1 \
  hufu exec --provider "$PYPI_PROVIDER" -- pip index versions "$PYPI_PROJECT"
env -u PIP_EXTRA_INDEX_URL -u PIP_FIND_LINKS -u PIP_NO_INDEX \
  PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1 \
  hufu exec --provider "$PYPI_PROVIDER" -- pip install --no-cache-dir \
    --no-deps --only-binary=:all: --target ./pypi-test-output "$PYPI_PROJECT==$PYPI_VERSION"
```

通过：受控项目有目标版本，wheel 安装到空目录，内部预置文件内容正确；换成未授权项目失败并出现 Hufu 拒绝审计。私有镜像如果返回未受信任的跨域文件链接、非 wheel 或不支持按项目划分的文件地址，不能以指向其他公共索引替代。pip 可能把带能力的 URL 打到输出：不要原样分享报错，先脱敏。

## Cargo：原生 cargo

先在专用空目录准备最小 Rust 项目与锁文件，只保留一个已知无依赖的 registry crate，使用精确版本（例如 `fixture = "=1.0.0"`，按实际 crate 更换）。确保没有项目级 `.cargo/config.toml`、显式 alternate registry 或路径依赖。用新 Hufu 临时 `CARGO_HOME` 运行：

```sh
hufu exec --provider "$CARGO_PROVIDER" -- cargo fetch --locked
```

通过：Cargo 解析稀疏索引并通过锁文件校验 crate 内容；Hufu 记录同一个 crate 的索引和归档读取。另建使用已存在但未授权 crate 的项目，确认 Hufu 拒绝。不要打印 Cargo 临时配置或启用会记录全部请求的客户端调试。

## OCI：原生 regctl，不改 Docker daemon

在终端 A 启动仅回环的只读桥，并保持运行。不要把进程输出中的配置目录上传或分享：

```sh
umask 077
hufu serve --provider "$OCI_PROVIDER" --driver oci --address 127.0.0.1:48123 --json > ./oci-report.json
```

在同一设备的终端 B 执行（`OCI_REPO` 是精确仓库，`OCI_DIGEST` 是管理员在独立可信渠道记录的**单平台镜像**清单 digest）：

```sh
reg_url=$(jq -er '.registry | select(startswith("http://127.0.0.1:"))' ./oci-report.json)
host=${reg_url#http://}
export DOCKER_CONFIG=$(jq -er '.docker_config' ./oci-report.json)
export REGCTL_CONFIG="$PWD/oci-regctl-acceptance.json"
img="$host/$OCI_REPO@$OCI_DIGEST"
regctl --host "reg=$host,tls=disabled" image digest "$img"
regctl --host "reg=$host,tls=disabled" image export "$img" ./oci-acceptance.tar
```

`tls=disabled` 只对 Hufu 本机桥；上游仍为 HTTPS。通过：digest 匹配且导出实际镜像层，验证预置层内容或本地加载到隔离 Engine 检查；用一个已存在、未授予的仓库重复，确认 Hufu 拒绝。分别记录 Docker Hub、GHCR 和公开匿名、私有凭据的结果；匿名成功不代表私库通过。关闭 A 的进程并清理测试输出、镜像及本次配置。

## 可选：专用仓库的写入门槛

**仅由管理员明确同意后，在专用非生产 provider / 项目 / crate / 镜像仓库执行。** 默认不运行本节，不写 pypi.org、crates.io 或生产 OCI 仓库。先确认测试资源可销毁、版本/tag 唯一。依次验证：① 无本机写意图，拒绝；② 有本机写意图，但服务器仍仅有读取权限，拒绝；③ 只给该资源追加表中的写权限，成功恰好一次。前两次同时核对上游无新版本/清单，且仍要验证未授权资源。第三次以原生读命令复查新版本/摘要，撤回临时写权限。不要向 CLI 指定额外上游索引、token 或其他仓库选项。

```sh
hufu exec --provider "$PYPI_TEST_PROVIDER" --allow-publish -- \
  twine upload --disable-progress-bar ./dist/test_package-1.0.0-py3-none-any.whl
hufu exec --provider "$CARGO_TEST_PROVIDER" --allow-publish -- cargo publish
```

Twine 一次只传一个已核对项目名的 wheel，Hufu 按 multipart 的项目名授权；不要传 `--repository-url` 或凭据选项。Cargo 在专用 crate 源目录运行，Hufu 选择隔离 registry；不要传 registry、index、token 或 config 覆盖选项。OCI 则用专用测试 provider 重启终端 A 的 `serve`，只在需要写意图的步骤添加 `--allow-publish`，重载终端 B 的报告并执行：

```sh
regctl --host "reg=$host,tls=disabled" image import \
  "$host/$OCI_TEST_REPO:$OCI_TEST_TAG" ./fixture-image.tar
```

## 证据与范围

每次记录设备 ID、provider、精确资源、客户端版本、产物版本/digest、允许/拒绝结果与脱敏审计关联号；不保存能力串、凭据或临时配置原文。已存在的隔离验收用真实 pip/Twine、Cargo 和 regctl，经 Hufu CLI 与服务端对本地测试上游完成读写和拒绝对照；这些不等于任一真实账号、生产私库、Docker Engine、Cargo yank/owner、PyPI 非 wheel 安装或任意镜像兼容性已通过。实际账号/私库按以上步骤独立验收。
