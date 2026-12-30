#!/bin/sh
# Reproducible acceptance checks; mutations affect only a fresh temporary copy.
# Usage: sh agent-skill/tests/verify.sh /absolute/hufu /absolute/verifier.sh
set -eu
[ "$#" -eq 2 ] || { echo 'usage: verify.sh /absolute/hufu /absolute/verify-agent-skill.sh' >&2; exit 2; }
bin=$1
verifier=$2
package=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cp -R "$package" "$work/agent-skill"
copy=$work/agent-skill
printf 'COPY standalone package: %s\n' "$copy"
(cd "$work" && sh agent-skill/examples/help-check.sh "$bin")
HUFU_BIN="$bin" HUFU_SKILL_DIR="$copy" sh "$verifier"
printf 'PASS copied package: zero surface differences\n'
# The executable checks cannot prove Agent instructions; guard examples against
# becoming an accidental direct fallback. Production authorization is tested
# separately with isolated CLI/runtime tests.
grep -Fq 'Fail closed.' "$copy/SKILL.md"
grep -Fq 'Never bypass Hufu' "$copy/SKILL.md"
grep -Fq 'Hufu-managed resources MUST use Hufu authorization' "$copy/safety.md"
awk '
  /^```/ { fenced=!fenced; next }
  fenced && /^[ 	]*(git|npm|pip|twine|cargo|curl|wget|ssh|gh|hf)[ 	]/ { bad=1 }
  fenced && /--public-direct|--insecure|--no-verify/ { bad=1 }
  fenced && /-- git push/ && !/--allow-push/ { bad=1 }
  fenced && /-- (npm publish|twine upload|cargo publish)/ && !/--allow-publish/ { bad=1 }
  END { exit bad }
' "$copy/examples/workflow.md"
printf 'PASS fail-closed routing examples: no direct managed commands or mutation without write-intent flag\n'

for mutation in missing-command missing-flag extra-flag flag-type flag-alias usage contract-version skill-version; do
    cp "$package/cli-contract.tsv" "$copy/cli-contract.tsv"
    cp "$package/SKILL.md" "$copy/SKILL.md"
    case "$mutation" in
      missing-command) awk '$0!="command|root|bind"' "$copy/cli-contract.tsv" > "$work/change";;
      missing-flag) awk '$0!="flag|root|local|--timeout|duration|-"' "$copy/cli-contract.tsv" > "$work/change";;
      extra-flag) awk '1; END {print "flag|exec|local|--invented|bool|-"}' "$copy/cli-contract.tsv" > "$work/change";;
      flag-type) awk '{if ($0=="flag|exec|local|--scope|string|-") print "flag|exec|local|--scope|int|-"; else print}' "$copy/cli-contract.tsv" > "$work/change";;
      flag-alias) awk '{if ($0=="flag|root|local|--help|bool|-h") print "flag|root|local|--help|bool|-x"; else print}' "$copy/cli-contract.tsv" > "$work/change";;
      usage) awk '{if ($0 ~ /^usage\|git-helper\|/) print "usage|git-helper|hufu git-helper [invented]"; else print}' "$copy/cli-contract.tsv" > "$work/change";;
      contract-version) awk '{if ($0 ~ /^version\|/) print "version|v9.9.9"; else print}' "$copy/cli-contract.tsv" > "$work/change";;
      skill-version) awk '{if ($0 ~ /^version: /) print "version: v9.9.9"; else print}' "$copy/SKILL.md" > "$work/change";;
    esac
    if [ "$mutation" = skill-version ]; then
        mv "$work/change" "$copy/SKILL.md"
    else
        mv "$work/change" "$copy/cli-contract.tsv"
    fi
    if HUFU_BIN="$bin" HUFU_SKILL_DIR="$copy" sh "$verifier" > "$work/negative.log" 2>&1; then
        echo "FAIL: mutation escaped detection: $mutation" >&2
        exit 1
    fi
    printf 'PASS negative: %s rejected (exit nonzero)\n' "$mutation"
    # Retain concise diff evidence, including the changed contract line.
    awk '/^[+-][^+-]/ || /^FAIL:/ {print}' "$work/negative.log"
done
# Fresh local non-connecting JSON observations; fake public pin, not operational trust.
"$bin" --data-dir "$work/client" --server example.invalid:7443 trust add --server example.invalid:7443 --pin sha256:0000000000000000000000000000000000000000000000000000000000000000 --json > "$work/trust.json"
"$bin" --data-dir "$work/client" --server example.invalid:7443 status --json > "$work/status.json"
"$bin" git-helper store > "$work/store.out"
"$bin" git-helper erase > "$work/erase.out"
[ ! -s "$work/store.out" ] && [ ! -s "$work/erase.out" ]
printf 'PASS git-helper store/erase: exit 0 and zero stdout\n'
printf 'OBSERVED trust JSON: '
awk '{print}' "$work/trust.json"
printf 'OBSERVED status JSON (non-connecting):\n'
awk '{print}' "$work/status.json"
printf 'PASS acceptance: standalone expanded templates + surface positive + 8 negative mutations + local JSON/no-op probes\n'
