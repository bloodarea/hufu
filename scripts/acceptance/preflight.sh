#!/usr/bin/env bash
# Local capability checks. No network, no credential reads, no repository writes.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
binary=${HUFU_BIN:-hufu}
if [[ -z ${HUFU_BIN:-} && -x "$here/hufu" ]]; then binary="$here/hufu"; fi
missing=0
use() { echo '用法：./preflight.sh [all|base|git|npm|pypi|cargo|oci|db|ssh|aws|models]'; }
tool() {
  if command -v -- "$1" >/dev/null 2>&1; then printf '通过  %s 在本机可用\n' "$1";
  else printf '缺少  %s\n' "$1"; missing=1; fi
}
flag() {
  local flag="$1"; shift
  local help
  if help=$("$binary" "$@" --help 2>/dev/null) && grep -F -- "$flag" <<<"$help" >/dev/null; then
    printf '通过  hufu %s 支持 %s\n' "$*" "$flag"
  else
    printf '缺少  hufu %s 的 %s（确认使用本包的客户端）\n' "$*" "$flag"; missing=1
  fi
}
[[ $# -le 1 ]] || { use >&2; exit 2; }
case "${1:-all}" in
  --help|-h) use; exit ;;
  all) modes=(base git npm pypi cargo oci db ssh aws models);;
  base|git|npm|pypi|cargo|oci|db|ssh|aws|models) modes=("$1");;
  *) use >&2; exit 2 ;;
esac
tool "$binary"
if (( missing )); then exit 1; fi
for mode in "${modes[@]}"; do
  printf '\n[%s]\n' "$mode"
  case "$mode" in
    base) for app in openssl flock curl; do tool "$app"; done;;
    git) tool git; tool node; flag --allow-push exec; flag --allow-push git-helper;;
    npm) tool node; tool npm; flag --allow-publish exec;;
    pypi) tool pip; tool twine; flag --allow-publish exec;;
    cargo) tool cargo; tool rustc; flag --allow-publish exec;;
    oci) tool regctl; tool jq; flag --driver serve;;
    db) tool psql; tool jq; flag --provider lease exec;;
    ssh) tool ssh; tool jq; flag --provider lease issue; flag --credential lease revoke;;
    aws) tool aws; flag --provider lease exec;;
    models) flag --public-direct model download; flag --sha256 model download;;
  esac
done
echo
echo '这只检查本机工具和客户端功能；不连接任何平台，不代表账户、网络或仓库验收通过。'
exit "$missing"
