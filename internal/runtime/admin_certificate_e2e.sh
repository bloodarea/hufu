#!/usr/bin/env bash
# admin_certificate_e2e.sh checks native Windows Schannel, embedded assets and stable restart pins.
# Run from repository root; optional first argument is a preserved pre-fix hufud executable.
# Random test credentials stay in the child environment and are never printed.
set -euo pipefail

task_tmp="$(cygpath -u "$(mktemp -d)")"
server_pid=""
cleanup() {
  trap - EXIT
  if [[ -n "$server_pid" ]] && kill -0 "$server_pid" 2>/dev/null; then
    kill -TERM "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  case "$task_tmp" in
    /tmp/*|/c/Users/*/AppData/Local/Temp/*|/d/Users/*/AppData/Local/Temp/*) rm -rf -- "$task_tmp" ;;
    *) printf 'unexpected temporary path; cleanup refused\n' >&2 ;;
  esac
}
trap cleanup EXIT
native_curl="/c/Windows/System32/curl.exe"
"$native_curl" --version
export HUFU_KEK="$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 | tr -d '\r\n')"
export HUFU_IDENTITY_FILE="$(cygpath -m "$task_tmp/server.identity")"
export HUFU_IDENTITY_PASSPHRASE="$(dd if=/dev/urandom bs=24 count=1 2>/dev/null | base64 | tr -d '\r\n')"

start_server() {
  local exe="$1" data="$2" logfile="$3"
  "$exe" serve --web --data-dir "$data" --admin-listen 127.0.0.1:0 --tunnel-listen 127.0.0.1:0 > "$logfile" 2>&1 &
  server_pid=$!
  local ready=0
  for _ in {1..100}; do
    if awk '/hufud ready:/{found=1} END{exit !found}' "$logfile"; then ready=1; break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  [[ "$ready" == 1 ]] || { printf 'service failed to start\n' >&2; exit 1; }
  admin_url="$(awk '/hufud ready:/{for(i=1;i<=NF;i++) if($i ~ /^admin=/){sub(/^admin=/,"",$i);print $i}}' "$logfile")"
  awk '/hufud ready:/' "$logfile"
}
stop_server() {
  kill -TERM "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  server_pid=""
}

if [[ -n "${1:-}" ]]; then
  printf 'BEFORE: preserved Ed25519 server\n'
  start_server "$1" "$task_tmp/before-data" "$task_tmp/before.log"
  set +e
  "$native_curl" --noproxy '*' -k -sS --max-time 5 -o NUL -w 'BEFORE_HTTP=%{http_code}\n' "$admin_url/api/v1/auth/csrf"
  before_exit=$?
  set -e
  printf 'BEFORE_CURL_EXIT=%s\n' "$before_exit"
  [[ "$before_exit" == 35 ]]
  stop_server
fi

go build -o "$task_tmp/hufud-after.exe" ./cmd/hufud
for run in 1 2; do
  printf 'AFTER START %s (same data-dir)\n' "$run"
  start_server "$task_tmp/hufud-after.exe" "$task_tmp/after-data" "$task_tmp/after-$run.log"
  code="$("$native_curl" --noproxy '*' -k -sS --max-time 5 -o NUL -w '%{http_code}' "$admin_url/api/v1/auth/csrf")"
  printf 'AFTER_%s_NATIVE_CURL_HTTP=%s\n' "$run" "$code"
  [[ "$code" == 204 ]]
  "$native_curl" --noproxy '*' -k -sS --max-time 5 -w '\nHOME_HTTP=%{http_code}\n' "$admin_url/" | awk '{sub(/\r$/, "")} /<title>|id="root"/{print; title=1} /^HOME_HTTP=200$/{print; status=1} END{exit !(title && status)}'
  stop_server
 done
pin1="$(awk '/hufud ready:/{for(i=1;i<=NF;i++) if($i ~ /^SPKI=/) print $i}' "$task_tmp/after-1.log")"
pin2="$(awk '/hufud ready:/{for(i=1;i<=NF;i++) if($i ~ /^SPKI=/) print $i}' "$task_tmp/after-2.log")"
[[ "$pin1" == "$pin2" ]]
printf 'PASS: restart SPKI identical; both native Schannel requests returned 204\n'
