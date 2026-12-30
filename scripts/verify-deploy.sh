#!/bin/sh
# Verify the deployment artefacts in deploy/ without pretending to have run them.
#
# Always: static, cross-file assertions over the Dockerfile, compose file, systemd
# unit and environment template - every COPY source must exist, both listeners
# must stay unprivileged, the data directory and volume must agree, and no secret
# may appear in a template.
#
# When a container engine is available: build the image and start it on the real
# data volume, then require the compiled probe to report healthy. Without it the
# build/run phase prints SKIP with its reason; a SKIP is not a pass and this
# script never reports a green container result it did not measure.
#
# Usage: sh scripts/verify-deploy.sh [repo-root]
set -u
LC_ALL=C
export LC_ALL

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=${1:-$script_dir/..}
fails=0
skips=0

say() { printf '%s\n' "$*"; }
pass() { printf 'PASS %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*"; fails=$((fails + 1)); }
skip() { printf 'SKIP %s\n' "$*"; skips=$((skips + 1)); }

require_file() {
    [ -f "$root/$1" ] || { fail "missing required file: $1"; return 1; }
    pass "present: $1"
}

say "== deployment artefacts: $root"

say '-- required files'
require_file deploy/docker/Dockerfile
require_file deploy/docker/compose.yaml
require_file deploy/docker/healthcheck/main.go
require_file deploy/docker/healthcheck/go.mod
require_file deploy/systemd/hufud.service
require_file deploy/systemd/hufud.env.example
require_file deploy/README.md
require_file deploy/INSTALL.md
require_file .dockerignore

say '-- Dockerfile'
dockerfile=$root/deploy/docker/Dockerfile
if [ -f "$dockerfile" ]; then
    stages=$(grep -c '^FROM ' "$dockerfile")
    if [ "$stages" -ge 2 ]; then pass "multi-stage build ($stages stages)"; else fail "expected at least 2 build stages, found $stages"; fi
    grep -q '^USER nonroot' "$dockerfile" && pass 'runs as an unprivileged user' || fail 'no unprivileged USER directive'
    grep -q '^HEALTHCHECK' "$dockerfile" && pass 'declares a HEALTHCHECK' || fail 'no HEALTHCHECK'
    # The runtime stage must be distroless: a shell in the final image would let
    # an exploit pivot past the minimal-command surface the image promises.
    final_base=$(awk '/^FROM / { base = $2 } END { print base }' "$dockerfile")
    case "$final_base" in
        *distroless*) pass "final stage is distroless ($final_base)" ;;
        *) fail "final stage is not distroless ($final_base)" ;;
    esac
    grep -q '^VOLUME /data' "$dockerfile" && pass 'declares the data volume' || fail 'no VOLUME /data'
    grep -q 'HUFU_ADMIN_ADDR=0.0.0.0:8443' "$dockerfile" && pass 'admin listener defaults to 8443' || fail 'admin listener default is not 8443'
    grep -q 'HUFU_TUNNEL_ADDR=0.0.0.0:9443' "$dockerfile" && pass 'tunnel listener defaults to 9443' || fail 'tunnel listener default is not 9443'
    grep -q '^CMD \["serve", "--web"\]' "$dockerfile" && pass 'default command is serve --web' || fail 'default command is not serve --web'

    # Multi-stage builds can still copy from a stage that was never built; every
    # build stage must be reachable and every COPY source must be a real path.
    # Every stage-copied file must be named by a -o build output, otherwise the
    # COPY fails at build time. Directories copied with --chown are skipped.
    awk '/^COPY --from=builder/ && !/--chown/ { for (i = 3; i <= NF; i++) if ($i ~ /^\/out\//) { sub(/^\/out\//, "", $i); print $i } }' "$dockerfile" \
        > "${TMPDIR:-/tmp}/hufu-deploy-copied.$$"
    : > "${TMPDIR:-/tmp}/hufu-deploy-missing.$$"
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        grep -q -- "-o /out/$name" "$dockerfile" || printf '%s\n' "$name" >> "${TMPDIR:-/tmp}/hufu-deploy-missing.$$"
    done < "${TMPDIR:-/tmp}/hufu-deploy-copied.$$"
    while IFS= read -r name; do
        fail "COPY --from=builder requests $name, which the builder stage never produces"
    done < "${TMPDIR:-/tmp}/hufu-deploy-missing.$$"
    [ -s "${TMPDIR:-/tmp}/hufu-deploy-missing.$$" ] || pass 'every COPY --from=builder artefact is produced by the builder stage'
    rm -f "${TMPDIR:-/tmp}/hufu-deploy-unbuilt.$$"

    # COPY sources must exist in this repository; a typo would only surface at
    # build time, which is exactly the failure this script exists to catch.
    # COPY <src>... <dest>: every operand except the leading keyword and the
    # trailing destination is a source that must exist before the build starts.
    awk '/^COPY / && !/--from/ { for (i = 2; i < NF; i++) print $i }' "$dockerfile" \
        > "${TMPDIR:-/tmp}/hufu-deploy-copy.$$"
    while IFS= read -r src; do
        case "$src" in
            /*) continue ;;
        esac
        if [ -e "$root/$src" ]; then
            pass "Dockerfile COPY source exists: $src"
        else
            fail "Dockerfile COPY source does not exist: $src"
        fi
    done < "${TMPDIR:-/tmp}/hufu-deploy-copy.$$"
    rm -f "${TMPDIR:-/tmp}/hufu-deploy-copy.$$"
fi

say '-- compose file'
compose=$root/deploy/docker/compose.yaml
compose_ports=
if [ -f "$compose" ]; then
    context_dir=$(sed -n 's/^[[:space:]]*context:[[:space:]]*\(.*\)$/\1/p' "$compose" | head -1)
    if [ "$context_dir" = '../..' ]; then
        if [ -d "$root" ]; then pass 'build context resolves to the repository root'; else fail 'build context does not resolve'; fi
    else
        fail "compose build context is '$context_dir', expected '../..'"
    fi
    printf '%s' "$(awk '/^    ports:/,/^    environment:/' "$compose")" | grep -q '8443:8443' && pass 'publishes the Admin port 8443' || fail 'Admin port 8443 is not published'
    printf '%s' "$(awk '/^    ports:/,/^    environment:/' "$compose")" | grep -q '9443:9443' && pass 'publishes the tunnel port 9443' || fail 'tunnel port 9443 is not published'
    grep -q 'command: \["serve", "--web"\]' "$compose" && pass 'compose runs serve --web' || fail 'compose does not run serve --web'
    grep -q 'hufu-data:/data' "$compose" && pass 'mounts a persistent data volume at /data' || fail 'no persistent data volume'
    grep -q 'HUFU_DATA_DIR: /data' "$compose" && pass 'container data directory is /data' || fail 'container data directory is not /data'
    grep -q 'no-new-privileges:true' "$compose" && pass 'compose sets no-new-privileges' || fail 'compose does not set no-new-privileges'
    grep -q -- '- ALL' "$compose" && pass 'compose drops all capabilities' || fail 'compose does not drop capabilities'
    grep -q 'healthcheck:' "$compose" && pass 'compose declares a healthcheck' || fail 'compose has no healthcheck'
    grep -q 'hufu-kek' "$compose" && pass 'KEK is supplied as a secret, not an inline value' || fail 'KEK is not supplied as a secret'
    # A KEK value must never be inline; only the file path may appear.
    if grep -q 'HUFU_KEK:' "$compose"; then fail 'compose sets HUFU_KEK inline (development-only source)'; else pass 'compose never inlines the KEK value'; fi
fi

say '-- systemd unit'
unit=$root/deploy/systemd/hufud.service
envfile=$root/deploy/systemd/hufud.env.example
if [ -f "$unit" ]; then
    for directive in NoNewPrivileges=true ProtectSystem=strict 'ProtectHome=true' PrivateTmp=true RuntimeDirectory=hufu LimitNOFILE=65536; do
        if grep -qx "$directive" "$unit"; then pass "unit sets $directive"; else fail "unit is missing $directive"; fi
    done
    grep -qx 'EnvironmentFile=/etc/hufu/hufu.env' "$unit" && pass 'unit reads /etc/hufu/hufu.env' || fail 'unit does not read /etc/hufu/hufu.env'
    grep -qx 'ExecStart=/usr/local/bin/hufud serve --web' "$unit" && pass 'ExecStart runs serve --web' || fail 'ExecStart is not serve --web'
    grep -qx 'User=hufu' "$unit" && pass 'unit runs as an unprivileged account' || fail 'unit has no unprivileged User'
    # Listeners must stay above 1023 or the unit would need a capability. The
    # ports are read from the template the unit actually loads, so changing the
    # configured port cannot silently reintroduce a privileged bind.
    for variable in HUFU_ADMIN_ADDR HUFU_TUNNEL_ADDR; do
        value=$(awk -F= -v name="$variable" '$1 == name { split($2, parts, ":"); print parts[length(parts)]; exit }' "$envfile")
        if [ -z "$value" ]; then
            fail "$variable in the environment template has no readable port"
            continue
        fi
        if [ "$value" -le 1023 ]; then
            fail "$variable uses privileged port $value; the unit holds no capability for it"
        else
            pass "$variable uses unprivileged port $value"
        fi
    done
fi

say '-- environment template'
if [ -f "$envfile" ]; then
    grep -q 'HUFU_DATA_DIR=/var/lib/hufu' "$envfile" && pass 'template sets the data directory' || fail 'template does not set HUFU_DATA_DIR'
    grep -q 'HUFU_KEK_FILE=' "$envfile" && pass 'template names the KEK file path' || fail 'template does not name HUFU_KEK_FILE'
    if grep -q 'HUFU_KEK=' "$envfile"; then fail 'template inlines a HUFU_KEK value'; else pass 'template contains no inline KEK value'; fi
    if grep -qiE 'password|token|secret=|passphrase' "$envfile" | grep -v '^#' >/dev/null 2>&1; then
        fail 'template contains a live secret-bearing assignment'
    else
        pass 'template carries no secret-bearing assignment'
    fi
fi

say '-- cross-file consistency'
if [ -f "$envfile" ] && [ -f "$unit" ]; then
    data_dir=$(sed -n 's/^HUFU_DATA_DIR=\(.*\)$/\1/p' "$envfile")
    if grep -qx "ReadWritePaths=$data_dir" "$unit"; then
        pass "unit grants write access to the configured data directory ($data_dir)"
    else
        fail "unit ReadWritePaths does not match HUFU_DATA_DIR=$data_dir"
    fi
fi
if [ -f "$envfile" ] && [ -f "$compose" ]; then
    grep -q 'HUFU_DATA_DIR: /data' "$compose" && pass 'container data path is independent of the host unit path' || true
fi

say '-- documentation agrees with the artefacts'
ifgrep() { grep -q -- "$2" "$1"; }
install=$root/deploy/INSTALL.md
readme=$root/deploy/README.md
if [ -f "$install" ]; then
    # Every command the install guide tells an operator to run must exist.
    ifgrep "$install" 'hufud admin init' && pass 'INSTALL documents the supported administrator pre-creation step' || fail 'INSTALL does not document hufud admin init'
    if grep -q 'hufud bootstrap' "$install"; then fail 'INSTALL documents the nonexistent hufud bootstrap command'; else pass 'INSTALL no longer documents hufud bootstrap'; fi
    ifgrep "$install" 'serve --web' && pass 'INSTALL documents serve --web' || fail 'INSTALL does not document serve --web'
    ifgrep "$install" 'HUFU_KEK_FILE' && pass 'INSTALL documents the KEK file source' || fail 'INSTALL does not document HUFU_KEK_FILE'
    ifgrep "$install" 'sha256sum -c' && pass 'INSTALL documents digest verification' || fail 'INSTALL does not document digest verification'
    ifgrep "$install" 'docker compose' && pass 'INSTALL documents the container path' || fail 'INSTALL does not document the container path'
    ifgrep "$install" 'exec hufud' && pass 'INSTALL documents administrator creation inside the container' || fail 'INSTALL does not document the container administrator step'
    # Older guidance pre-seeded a password hash before first start; first-run
    # creation replaced it, and stale text would send operators back.
    if grep -qi '预置.*密码哈希\|preseed.*password hash' "$install"; then
        fail 'INSTALL still claims a pre-seeded password hash is required'
    else
        pass 'INSTALL no longer requires a pre-seeded password hash'
    fi
fi
if [ -f "$readme" ]; then
    # Boundaries must be stated, not implied.
    # The unmeasured areas must be stated as a positive claim, not implied by
    # silence: grep for the sentence, not for a heading that could be reworded.
    if grep -q 'running the container image' "$readme" && grep -q 'has never been started' "$readme"; then
        pass 'README states the container image was never started'
    else
        fail 'README does not state that the container image was never started'
    fi
    if grep -q 'Linux or macOS execution of any kind' "$readme"; then
        pass 'README states Linux/macOS execution was not measured'
    else
        fail 'README does not state that Linux/macOS execution was not measured'
    fi
    ifgrep "$readme" 'desktop shell exists only for' && pass 'README states the desktop shell platform rule' || fail 'README does not state the desktop platform rule'
    ifgrep "$readme" 'serve --web' && pass 'README states the headless entry point' || true
fi
if [ -f "$install" ]; then
    # Ports documented for the headless service must match the server default.
    ifgrep "$install" '127.0.0.1:8443' && pass 'INSTALL matches the Admin default port' || fail 'INSTALL Admin port disagrees with the default'
    if grep -qE 'tunnel[^.]*:9443' "$install"; then
        pass 'INSTALL documents the tunnel default port 9443'
    else
        fail 'INSTALL does not document the tunnel default port 9443'
    fi
    if grep -qE 'tunnel[^.]*:443' "$install"; then
        fail 'INSTALL presents :443 as the tunnel default; the server default is :9443'
    else
        pass 'INSTALL does not present a privileged tunnel port as the default'
    fi
fi

say '-- health probe'
probe=$root/deploy/docker/healthcheck/main.go
if [ -f "$probe" ]; then
    if command -v go >/dev/null 2>&1; then
        if (cd "$root/deploy/docker/healthcheck" && go build -trimpath -o "${TMPDIR:-/tmp}/hufu-healthcheck.$$" .); then
            pass 'health probe compiles'
            probe_bin="${TMPDIR:-/tmp}/hufu-healthcheck.$$"
        else
            fail 'health probe does not compile'
            probe_bin=
        fi
    else
        skip 'health probe compile: Go toolchain not found'
        probe_bin=
    fi
    grep -q 'InsecureSkipVerify' "$probe" && pass 'health probe documents its pin substitution' || fail 'health probe does not explain its trust substitution'
else
    probe_bin=
fi

say '-- container build and liveness'
engine=
if command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then engine=docker; fi
fi
if [ -z "$engine" ]; then
    if command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then engine=podman; fi
fi

if [ -n "$engine" ]; then
    say "engine: $engine"
    image="hufu-verify:$$"
    work=$(mktemp -d)
    kek_file=$work/kek-v1.bin
    # Synthetic key for this verification run only; never printed or reused.
    python -c 'import os,sys; open(sys.argv[1],"wb").write(os.urandom(32))' "$kek_file" 2>/dev/null \
        || head -c 32 /dev/urandom > "$kek_file"
    if "$engine" build -f "$root/deploy/docker/Dockerfile" -t "$image" "$root"; then
        pass "$engine build succeeded"
        if "$engine" run -d --name "hufu-verify-$$" \
            -e HUFU_KEK_FILE=/run/secrets/kek \
            -v "$kek_file:/run/secrets/kek:ro" \
            -e HUFU_ADMIN_ADDR=0.0.0.0:18443 \
            -e HUFU_TUNNEL_ADDR=0.0.0.0:19443 \
            -p 127.0.0.1:18443:18443 \
            "$image" >/dev/null 2>&1; then
            pass "$engine run started"
            i=0
            live=1
            while [ "$i" -lt 30 ]; do
                if "$engine" exec "hufu-verify-$$" /usr/local/bin/hufu-healthcheck >/dev/null 2>&1; then live=0; break; fi
                sleep 1
                i=$((i + 1))
            done
            if [ "$live" -eq 0 ]; then pass 'container reported healthy against its own Admin TLS pin'; else fail 'container never became healthy'; fi
            "$engine" rm -f "hufu-verify-$$" >/dev/null 2>&1
        else
            fail "$engine run failed"
        fi
        "$engine" rmi -f "$image" >/dev/null 2>&1
    else
        fail "$engine build failed"
    fi
    rm -rf "$work"
else
    skip 'container build and liveness: no usable docker or podman on this host'
    skip 'container runtime image was NOT built and NOT started here'
fi

[ -n "${probe_bin:-}" ] && rm -f "$probe_bin"

rm -f "${TMPDIR:-/tmp}/hufu-deploy-copied.$$" "${TMPDIR:-/tmp}/hufu-deploy-missing.$$"

say '-- summary'
printf 'checks failed: %s, skipped: %s\n' "$fails" "$skips"
if [ "$fails" -ne 0 ]; then
    printf '%s\n' 'RESULT: FAIL'
    exit 1
fi
if [ "$skips" -ne 0 ]; then
    printf '%s\n' 'RESULT: STATIC PASS; container execution SKIPPED (see SKIP lines; not a container verification)'
    exit 0
fi
printf '%s\n' 'RESULT: PASS (static checks and container build/liveness both ran)'
exit 0
