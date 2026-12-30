#!/usr/bin/env bash
# Run the standalone trial in a dedicated, local account. Nothing is exposed to the network.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
bin=${HUFU_TRIAL_BIN:-"$here/hufud"}
root=${HUFU_TRIAL_HOME:-"$HOME/.local/state/hufu-real-device-test"}
admin_port=${HUFU_TRIAL_ADMIN_PORT:-18443}
tunnel_port=${HUFU_TRIAL_TUNNEL_PORT:-19443}
[[ -x "$bin" ]] || { echo '找不到 hufud；请从 Linux 真机验收包运行。' >&2; exit 1; }
[[ $root == /* && ! -L "$root" ]] || { echo '测试目录须为绝对路径且不能是符号链接。' >&2; exit 1; }
for port in "$admin_port" "$tunnel_port"; do
  [[ $port =~ ^[1-9][0-9]{3,4}$ && $port -ge 1024 && $port -le 65535 ]] || { echo '请使用 1024 到 65535 之间的端口。' >&2; exit 1; }
done
[[ "$admin_port" != "$tunnel_port" ]] || { echo '管理端口和设备端口不能相同。' >&2; exit 1; }
mkdir -p -- "$root"
[[ -O "$root" && $(stat -c %a -- "$root") == 700 ]] || { echo '测试目录须归当前账户所有，权限为 0700。' >&2; exit 1; }
# Avoid a second trial using the same state directory.
exec 9>"$root/.trial.lock"
flock -n 9 || { echo '该测试目录已有一套虎符正在运行。' >&2; exit 1; }
make_passphrase() {
  local file="$1" identity="$2"
  [[ ! -L "$file" && ! -L "$identity" ]] || { echo '身份文件不能是符号链接。' >&2; exit 1; }
  if [[ ! -e "$file" ]]; then
    [[ ! -e "$identity" ]] || { echo '已有身份文件但缺少口令文件；停止而不是重建身份。' >&2; exit 1; }
    (set -o noclobber; openssl rand -hex 32 >"$file")
  fi
  [[ -f "$file" && -O "$file" && $(stat -c %a -- "$file") == 600 && $(wc -c <"$file") == 65 ]] ||
    { echo '专用口令文件状态或权限不正确。' >&2; exit 1; }
}
make_passphrase "$root/server-passphrase" "$root/server.identity"
make_passphrase "$root/device-passphrase" "$root/device.identity"
for dir in server client; do
  [[ ! -L "$root/$dir" ]] || { echo '数据目录不能是符号链接。' >&2; exit 1; }
  mkdir -p -- "$root/$dir"
  [[ -O "$root/$dir" && $(stat -c %a -- "$root/$dir") == 700 ]] ||
    { echo '数据目录必须归当前账户所有，权限为 0700。' >&2; exit 1; }
done
unset HUFU_KEK HUFU_KEK_FILE HUFU_KEK_VERSION HUFU_DATABASE_PATH HUFU_DATA_DIR HUFU_VAULT_KV_ADDR HUFU_VAULT_KV_TOKEN HUFU_TUNNEL_ADVERTISE_ADDR
export HUFU_IDENTITY_FILE="$root/server.identity"
export HUFU_IDENTITY_PASSPHRASE="$(<"$root/server-passphrase")"
printf '管理台：https://127.0.0.1:%s/\n设备端口：127.0.0.1:%s\n测试目录：%s\n按 Ctrl+C 停止，不会删除测试数据。\n' "$admin_port" "$tunnel_port" "$root"
exec "$bin" serve --web --data-dir "$root/server" --admin-listen "127.0.0.1:$admin_port" --tunnel-listen "127.0.0.1:$tunnel_port"
