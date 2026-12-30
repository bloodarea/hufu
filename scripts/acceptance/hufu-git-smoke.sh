#!/usr/bin/env bash
# Read-only paired-device smoke for exactly one private Git repository.
set +x
set -euo pipefail
umask 077
d() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
case "${1:-}" in
  --help|-h)
    cat <<'HELP'
Usage: scripts/acceptance/hufu-git-smoke.sh
Requires Bash, Git, Node, hufu, and an already approved Hufu device.
Set HUFU_SERVER, HUFU_GIT_PROVIDER, HUFU_GIT_UPSTREAM, and HUFU_GIT_REPO.
URLs must be credential-free HTTPS. Repo must be a private, nonempty fixture.
Optional: HUFU_BIN, HUFU_SMOKE_DATA_DIR, HUFU_SMOKE_IDENTITY_FILE,
and HUFU_SMOKE_PASSPHRASE_FILE (last two together, as absolute paths).
For Git providers using proxy (PAT or OAuth), never uploads or writes upstream.
HELP
    exit 0;;
  '') [[ $# == 0 ]] || exit 2;;
  *) d 'See --help';;
esac
for executable in node git "${HUFU_BIN:-hufu}"; do
  command -v "$executable" >/dev/null || d "Missing required program: $executable"
done
hufu=$(command -v "${HUFU_BIN:-hufu}")
case "$hufu" in /*) ;; *) hufu="$PWD/$hufu";; esac
if ! node <<'NODE'
const e=process.env, no=()=>process.exit(1)
const server=e.HUFU_SERVER||'', provider=e.HUFU_GIT_PROVIDER||''
if (!/^(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\]):[0-9]{1,5}$/.test(server) ||
    +server.split(':').at(-1)<1 || +server.split(':').at(-1)>65535 ||
    !/^[a-zA-Z0-9_-]{1,128}$/.test(provider)) no()
function parse(raw='') {
  if (!/^https:\/\/(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]{1,5})?(?:\/[a-zA-Z0-9._~-]+)*\/?$/.test(raw) ||
      raw.split('/').some(x=>x==='.'||x==='..')) no()
  try {return new URL(raw)} catch {no()}
}
const b=parse(e.HUFU_GIT_UPSTREAM), r=parse(e.HUFU_GIT_REPO)
const prefix=b.pathname.replace(/\/$/,'')+'/'
if (r.origin!==b.origin || !r.pathname.startsWith(prefix) || r.pathname.slice(prefix.length).split('/').filter(Boolean).length<2 || r.pathname.endsWith('/')) no()
NODE
then d 'Use a valid server, provider ID, and exact repository HTTPS URL under the upstream prefix'; fi
global=(--server "$HUFU_SERVER")
if [[ -n "${HUFU_SMOKE_DATA_DIR:-}" ]]; then
  [[ $HUFU_SMOKE_DATA_DIR = /* ]] || d 'Use an absolute HUFU_SMOKE_DATA_DIR'
  global+=(--data-dir "$HUFU_SMOKE_DATA_DIR")
fi
if [[ -n "${HUFU_SMOKE_IDENTITY_FILE:-}${HUFU_SMOKE_PASSPHRASE_FILE:-}" ]]; then
  [[ ${HUFU_SMOKE_IDENTITY_FILE:-} = /* && ${HUFU_SMOKE_PASSPHRASE_FILE:-} = /* &&
     -r $HUFU_SMOKE_IDENTITY_FILE && -r $HUFU_SMOKE_PASSPHRASE_FILE ]] || d 'Use both absolute readable identity paths'
  global+=(--identity-file "$HUFU_SMOKE_IDENTITY_FILE" --identity-passphrase-file "$HUFU_SMOKE_PASSPHRASE_FILE")
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/hufu-git-smoke.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$tmp"
for name in $(compgen -e); do
  case "$name" in GIT_*|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|http_proxy|https_proxy|all_proxy|no_proxy) unset "$name";; esac
done
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
export http_proxy=http://127.0.0.1:1 https_proxy=http://127.0.0.1:1 all_proxy=http://127.0.0.1:1 no_proxy=127.0.0.1
export HTTP_PROXY=$http_proxy HTTPS_PROXY=$https_proxy ALL_PROXY=$all_proxy NO_PROXY=$no_proxy
"$hufu" "${global[@]}" status --connect --json >status.json 2>step.err ||
  d 'Pairing, reachability, or server trust failed'
node -e 'const s=require("./status.json");if(s.trusted!==true||s.connection!=="connected")process.exit(1)' 2>/dev/null ||
  d 'Hufu did not report a trusted, connected session'
"$hufu" "${global[@]}" exec --provider "$HUFU_GIT_PROVIDER" --upstream "$HUFU_GIT_UPSTREAM" -- \
  git -c http.followRedirects=false ls-remote --exit-code "$HUFU_GIT_REPO" HEAD >head.out 2>step.err ||
  d 'Private Git read failed; inspect sanitized Hufu audit, exact repo policy and upstream credentials'
grep -Eq '^([a-f0-9]{40}|[a-f0-9]{64})[[:space:]]+HEAD$' head.out || d 'No expected HEAD object ID'
printf 'PASS: paired Hufu device resolved private Git HEAD; verify exact repo in audit\n'
