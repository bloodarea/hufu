#!/usr/bin/env bash
set -euo pipefail

repo_root="$(pwd)"
tmpdir="$(mktemp -d)"
pid=""
cleanup() {
  trap - EXIT
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  case "$tmpdir" in
    /tmp/*|/c/Users/*/AppData/Local/Temp/*|/d/Users/*/AppData/Local/Temp/*) rm -rf -- "$tmpdir" ;;
    *) printf 'refusing cleanup of unexpected temp path: %s\n' "$tmpdir" >&2; exit 1 ;;
  esac
}
trap cleanup EXIT

admin_port=$((30000 + RANDOM % 20000))
tunnel_port=$((50000 + RANDOM % 10000))
admin_url="https://127.0.0.1:${admin_port}"
exe="$tmpdir/hufud.exe"
curl_local() {
  curl --noproxy "*" "$@"
}


printf 'COMMAND: go build -o <temp>/hufud.exe ./cmd/hufud\n'
go build -o "$exe" ./cmd/hufud
export HUFU_KEK="$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 | tr -d '\r\n')"
export HUFU_IDENTITY_FILE="$tmpdir/server.identity"
export HUFU_IDENTITY_PASSPHRASE="$(dd if=/dev/urandom bs=24 count=1 2>/dev/null | base64 | tr -d '\r\n')"
printf 'COMMAND: hufud.exe serve --web --data-dir <temp>/data --admin-listen 127.0.0.1:%s --tunnel-listen 127.0.0.1:%s\n' "$admin_port" "$tunnel_port"
"$exe" serve --web --data-dir "$tmpdir/data" --admin-listen "127.0.0.1:$admin_port" --tunnel-listen "127.0.0.1:$tunnel_port" > >(tee "$tmpdir/server.log") 2>&1 &
pid=$!

ready=0
for _ in {1..100}; do
  code="$(curl_local -k -sS --max-time 1 -o /dev/null -w '%{http_code}' "$admin_url/api/v1/auth/csrf" 2>/dev/null || true)"
  if [[ "$code" == "204" ]]; then ready=1; break; fi
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  sleep 0.1
done
if [[ "$ready" != "1" ]]; then
  printf 'server did not become ready at %s\n' "$admin_url" >&2
  exit 1
fi

printf 'COMMAND: curl -k -sS -D <headers> -o /dev/null -w "%%{http_code}\\n" %s/api/v1/auth/csrf\n' "$admin_url"
headers="$tmpdir/csrf.headers"
csrf_code="$(curl_local -k -sS -D "$headers" -o /dev/null -w '%{http_code}' "$admin_url/api/v1/auth/csrf")"
printf 'CSRF HTTP status: %s\n' "$csrf_code"
[[ "$csrf_code" == "204" ]]
awk 'BEGIN { IGNORECASE=1 } /^Set-Cookie: __Host-hufu_admin_csrf=/ { sub(/__Host-hufu_admin_csrf=[^;]*/, "__Host-hufu_admin_csrf=<redacted>"); print; found=1 } END { if (!found) exit 1 }' "$headers"

printf 'COMMAND: curl -k -sS -w "\\nHTTP %%{http_code}\\n" %s/\n' "$admin_url"
curl_local -k -sS -w '\nHTTP %{http_code}\n' "$admin_url/" | awk '/<title>/{ print; title=1 } /^HTTP [0-9][0-9][0-9]$/{ print; status=1 } END { if (!title || !status) exit 1 }'

printf 'COMMAND: kill -INT <hufud-pid>\n'
kill -INT "$pid"
set +e
wait "$pid"
exit_code=$?
set -e
pid=""
printf 'SIGINT exit code: %s\n' "$exit_code"
[[ "$exit_code" == "0" ]]
set +e
curl_local -k -sS --connect-timeout 1 --max-time 1 -o /dev/null "$admin_url/api/v1/auth/csrf" 2>/dev/null
closed_code=$?
set -e
printf 'post-shutdown curl exit code: %s (7 means connection refused)\n' "$closed_code"
[[ "$closed_code" == "7" ]]
