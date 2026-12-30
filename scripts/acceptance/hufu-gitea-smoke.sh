#!/usr/bin/env bash
# Paired-device, read-only smoke for exact private Git and npm resources.
set +x
set -euo pipefail
umask 077

usage() {
  cat <<'USAGE'
Usage: scripts/acceptance/hufu-gitea-smoke.sh

Run on a device already paired with Hufu. Requires Bash, Git, Node, npm and hufu.
Set these non-secret environment variables:
  HUFU_SERVER        Hufu tunnel host:port
  HUFU_GIT_PROVIDER  Existing Git provider ID with git:pull
  HUFU_GIT_UPSTREAM  Canonical HTTPS Gitea base, including any mount prefix
  HUFU_GIT_REPO      Exact private HTTPS clone URL ending in .git (nonempty repo)
  HUFU_NPM_PROVIDER  Existing npm registry provider ID with npm:install
  HUFU_NPM_PACKAGE   Exact private @scope/name (dependency-free smoke fixture)
  HUFU_NPM_VERSION   Exact version (for example 1.0.0)
Optional: HUFU_BIN, HUFU_SMOKE_DATA_DIR, HUFU_SMOKE_IDENTITY_FILE and
HUFU_SMOKE_PASSPHRASE_FILE (only paths to existing files). Do not supply a PAT,
password, signed URL or other credential. The script never enrolls, pushes or
publishes. It requires the server to have the upstream credentials already.

Native Git/npm direct egress uses a closed local proxy, except the Hufu bridge
on loopback. Use server audit to confirm the exact resources and actions.
USAGE
}
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
case "${1:-}" in --help|-h) usage; exit 0;; '') ;; *) usage >&2; exit 2;; esac
[[ $# -eq 0 ]] || exit 2
config=(HUFU_SERVER HUFU_GIT_PROVIDER HUFU_GIT_UPSTREAM HUFU_GIT_REPO HUFU_NPM_PROVIDER HUFU_NPM_PACKAGE HUFU_NPM_VERSION)
for key in "${config[@]}"; do [[ -n ${!key:-} ]] || die "Set $key (see --help)"; done
for executable in git node npm "${HUFU_BIN:-hufu}"; do
  command -v "$executable" >/dev/null || die "Missing executable: $executable"
done
# Resolve before moving into the isolated project; local HUFU_BIN paths work.
hufu=$(command -v "${HUFU_BIN:-hufu}")
case "$hufu" in /*) ;; *) hufu="$PWD/$hufu";; esac
# Refuse userinfo, URL queries and noncanonical paths before invoking any client.
if ! node <<'NODE'
const e = process.env
const valid = (v, re) => typeof v === 'string' && re.test(v)
function no() { process.exit(1) }
if (!valid(e.HUFU_SERVER, /^(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):[0-9]{1,5}$/)) no()
if (!valid(e.HUFU_GIT_PROVIDER, /^[A-Za-z0-9_-]{1,128}$/) ||
    !valid(e.HUFU_NPM_PROVIDER, /^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,128}$/)) no()
function url(raw) {
  if (!/^https:\/\/(?:[A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~-]+)*\/?$/.test(raw)) no()
  try { new URL(raw) } catch { no() }
  if (raw.split('/').some(s => s === '.' || s === '..')) no()
  return raw
}
const base = url(e.HUFU_GIT_UPSTREAM).replace(/\/$/, '')
const repo = url(e.HUFU_GIT_REPO)
if (!repo.startsWith(base + '/') || !/^[A-Za-z0-9._~-]+\/[A-Za-z0-9._~-]+\.git$/.test(repo.slice(base.length + 1))) no()
if (!valid(e.HUFU_NPM_PACKAGE, /^@[a-z0-9_][a-z0-9_.-]*\/[a-z0-9_][a-z0-9_.-]*$/)) no()
if (!valid(e.HUFU_NPM_VERSION, /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/)) no()
NODE
then die "Invalid server, provider, HTTPS Git URL, npm package or exact version (see --help)"; fi

global=(--server "$HUFU_SERVER")
if [[ -n ${HUFU_SMOKE_DATA_DIR:-} ]]; then
  [[ $HUFU_SMOKE_DATA_DIR = /* ]] || die "Use an absolute HUFU_SMOKE_DATA_DIR"
  global+=(--data-dir "$HUFU_SMOKE_DATA_DIR")
fi
if [[ -n ${HUFU_SMOKE_IDENTITY_FILE:-}${HUFU_SMOKE_PASSPHRASE_FILE:-} ]]; then
  [[ ${HUFU_SMOKE_IDENTITY_FILE:-} = /* && ${HUFU_SMOKE_PASSPHRASE_FILE:-} = /* &&
     -r $HUFU_SMOKE_IDENTITY_FILE && -r $HUFU_SMOKE_PASSPHRASE_FILE ]] ||
    die "Both encrypted-identity and passphrase paths must be absolute and readable"
  global+=(--identity-file "$HUFU_SMOKE_IDENTITY_FILE" --identity-passphrase-file "$HUFU_SMOKE_PASSPHRASE_FILE")
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/hufu-gitea-smoke.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$tmp"
mkdir project
# Drop ambient Git rewrites, credentials, tracing and npm auth/config.
while IFS= read -r name; do
  case "$name" in
    GIT_*|NPM_CONFIG_*|npm_config_*|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|http_proxy|https_proxy|all_proxy|no_proxy|NODE_DEBUG|NODE_DEBUG_NATIVE)
      unset "$name";;
  esac
done < <(compgen -e)
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
export NPM_CONFIG_GLOBALCONFIG=/dev/null NPM_CONFIG_UPDATE_NOTIFIER=false
export http_proxy=http://127.0.0.1:1 https_proxy=http://127.0.0.1:1 all_proxy=http://127.0.0.1:1 no_proxy=127.0.0.1
export HTTP_PROXY=$http_proxy HTTPS_PROXY=$https_proxy ALL_PROXY=$all_proxy NO_PROXY=$no_proxy

if ! "$hufu" "${global[@]}" status --connect --json >status.json 2>step.err; then
  die "Paired Hufu connection failed. Check the pinned server address, device approval and tunnel reachability."
fi
node -e 'const s=require("./status.json"); if(s.trusted!==true || s.connection!=="connected") process.exit(1)' 2>/dev/null ||
  die "Hufu did not report a trusted, connected session."
printf 'PASS: paired Hufu connection\n'

if ! "$hufu" "${global[@]}" exec --provider "$HUFU_GIT_PROVIDER" --upstream "$HUFU_GIT_UPSTREAM" -- \
     git -c http.followRedirects=false ls-remote --exit-code "$HUFU_GIT_REPO" HEAD >git.out 2>step.err; then
  die "Private Git read failed. Check the exact repo/base, git:pull policy and server-side credential."
fi
grep -Eq '^([0-9a-f]{40}|[0-9a-f]{64})[[:space:]]+HEAD$' git.out ||
  die "Git did not return a HEAD for the expected repository."
printf 'PASS: private Git HEAD through Hufu\n'

cd project
printf '{"name":"hufu-gitea-smoke","version":"0.0.0","private":true}\n' >package.json
scope=${HUFU_NPM_PACKAGE%%/*}
run_npm() {
  local cache=$1
  shift
  "$hufu" "${global[@]}" exec --provider "$HUFU_NPM_PROVIDER" --scope "$scope" -- \
    npm "$@" --ignore-scripts --no-audit --no-fund --fetch-retries=0 --fetch-timeout=15000 \
    --cache "$tmp/$cache" --registry http://127.0.0.1:1 >"$tmp/npm.out" 2>"$tmp/step.err"
}
verify_npm() {
  node <<'NODE'
const fs = require('node:fs')
const pkg = process.env.HUFU_NPM_PACKAGE
const version = process.env.HUFU_NPM_VERSION
const read = p => JSON.parse(fs.readFileSync(p, 'utf8'))
const lock = read('package-lock.json')
const dir = 'node_modules/' + pkg
const entry = lock.packages?.[dir]
const installed = read(dir + '/package.json')
if (!entry || entry.version !== version || installed.name !== pkg || installed.version !== version ||
    !/^sha(?:1|256|384|512)-[A-Za-z0-9+/]+=*(?:\s|$)/.test(entry.integrity || '') ||
    Object.prototype.hasOwnProperty.call(entry, 'resolved')) process.exit(1)
NODE
}
run_npm install-cache install --save-exact "$HUFU_NPM_PACKAGE@$HUFU_NPM_VERSION" ||
  die "Private npm install failed. Check the scoped package/version, npm:install policy, Gitea registry base and server-side credential."
verify_npm >/dev/null 2>&1 || die "Unexpected installed package or nonportable lockfile. Check that both Hufu binaries have the Gitea npm compatibility fix."
printf 'PASS: private npm install; version and integrity recorded without temporary URL\n'
run_npm ci-cache ci || die "Private npm ci failed on the fresh Hufu bridge with an empty cache."
verify_npm >/dev/null 2>&1 || die "npm ci did not restore the exact package from the portable lockfile."
printf 'PASS: private npm ci on a fresh bridge with an empty cache\n'
