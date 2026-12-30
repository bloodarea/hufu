#!/bin/sh
# Offline guard regression suite. All generated files stay under scripts/testdata.
# No fixed credential values; negative samples exercise syntax, not real secrets.
set -eu

script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
selection=${1:-all}
case "$selection" in
    all|positive|negative) ;;
    *) printf '%s\n' 'usage: selftest.sh [all|positive|negative]' >&2; exit 2 ;;
esac
work=$(mktemp -d "$script_dir/testdata/.work.XXXXXX")
# MSYS mktemp may return a drive path while pwd returns a POSIX path.
work=$(CDPATH= cd "$work" && pwd)
cleanup() {
    case "$work" in
        "$script_dir"/testdata/.work.*) rm -rf "$work" ;;
        *) printf '%s\n' 'ERROR selftest: refusing unsafe cleanup path' >&2 ;;
    esac
}
trap cleanup 0
trap 'exit 2' HUP INT TERM
binary=$work/guard.exe
printf '%s\n' 'BUILD: Go standard-library guard (no module dependency resolution)'
GO111MODULE=off GOWORK=off go build -o "$binary" "$script_dir/guard/main.go"
passed=0

make_clean() {
    target=$1
    mkdir -p "$target/internal/proxy" "$target/docs/internal"
    cp "$script_dir/testdata/clean/stream.go.txt" "$target/internal/proxy/stream.go"
    cp "$script_dir/testdata/clean/output.go.txt" "$target/output.go"
    printf 'module example.com/hufu-guard-fixture\n\ngo 1.22\n' > "$target/go.mod"
    printf '# Implemented sample\nThis page describes the fixture currently present.\n' > "$target/docs/guide.md"
    cp "$script_dir/testdata/violations/public.md.txt" "$target/docs/internal/plan.md"
    git -C "$target" init -q
}

expect_exit() {
    expected=$1
    label=$2
    mode=$3
    target=$4
    output=$work/$label.log
    printf '\nCOMMAND: "%s" %s "%s"\n' "$binary" "$mode" "$target"
    actual=0
    "$binary" "$mode" "$target" > "$output" 2>&1 || actual=$?
    printf 'EXIT: %s (expected %s) [%s]\n' "$actual" "$expected" "$label"
    if [ "$actual" -ne "$expected" ]; then
        while IFS= read -r line; do printf '%s\n' "$line"; done < "$output"
        printf 'FAIL selftest: unexpected exit for %s\n' "$label" >&2
        exit 1
    fi
    passed=$((passed + 1))
}

expect_text() {
    text=$1
    if ! grep -F "$text" "$output"; then
        printf 'FAIL selftest: missing expected output: %s\n' "$text" >&2
        while IFS= read -r line; do printf '%s\n' "$line"; done < "$output"
        exit 1
    fi
}

if [ "$selection" = all ] || [ "$selection" = positive ]; then
    clean=$work/clean
    make_clean "$clean"
    expect_exit 0 clean-all all "$clean"
    expect_text 'PASS proxy: scanned 1 Go files'
    expect_text 'PASS logs: scanned 2 Go files'
    expect_text 'PASS docs: scanned 1 public documents; docs/internal excluded'
    expect_text 'PASS go vet ./...'
    expect_text 'PASS gofmt -l'
    expect_text 'PASS git diff --check'
    expect_text 'PASS git diff --cached --check'

    empty=$work/no-go
    mkdir -p "$empty"
    git -C "$empty" init -q
    expect_exit 0 missing-go-and-directories all "$empty"
    expect_text 'SKIP proxy: internal/proxy does not exist'
    expect_text 'SKIP logs: no first-party Go source or tests'
    expect_text 'SKIP docs: docs does not exist'
    expect_text 'SKIP go vet ./...: go.mod does not exist'
    expect_text 'SKIP gofmt -l: no first-party Go source or tests'

    printf 'module example.com/empty\n\ngo 1.22\n' > "$empty/go.mod"
    expect_exit 0 module-without-packages quality "$empty"
    expect_text 'SKIP go vet ./...: no first-party Go packages'

    headers=$work/valid-headers
    make_clean "$headers"
    mkdir -p "$headers/internal/headercheck" "$headers/cmd/tool"
    printf '/* Caution: stream all bodies; never log credentials. */\n\npackage headercheck\n' > "$headers/internal/headercheck/block.go"
    printf '//go:build !never\n\n// Caution: keep long-lived credentials on the server.\npackage main\n\nfunc main() {}\n' > "$headers/cmd/tool/main.go"
    expect_exit 0 valid-file-headers headers "$headers"
    expect_text 'PASS headers: scanned 3 Go files'

    excluded=$work/excluded-paths
    mkdir -p "$excluded/internal/proxy"
    cp "$script_dir/testdata/clean/stream.go.txt" "$excluded/internal/proxy/stream.go"
    for dir in references/upstream docs/internal/design vendor/upstream testdata/fixture; do
        mkdir -p "$excluded/$dir"
        cp "$script_dir/testdata/violations/output.go.txt" "$excluded/$dir/unsafe.go"
    done
    expect_exit 0 explicit-exclusions logs "$excluded"
    expect_text 'SCOPE Go: excludes references/, docs/internal/, vendor/, testdata/'
    expect_text 'PASS logs: scanned 1 Go files'
fi

if [ "$selection" = all ] || [ "$selection" = negative ]; then
    bad=$work/violations
    make_clean "$bad"
    cp "$script_dir/testdata/violations/stream.go.txt" "$bad/internal/proxy/stream.go"
    cp "$script_dir/testdata/violations/output.go.txt" "$bad/output.go"
    cp "$script_dir/testdata/violations/public.md.txt" "$bad/docs/guide.md"

    expect_exit 1 forbidden-proxy proxy "$bad"
    expect_text 'internal/proxy/stream.go:11: PROXY_BUFFER: forbidden io.ReadAll'
    expect_text 'internal/proxy/stream.go:12: PROXY_BUFFER: forbidden io/ioutil.ReadAll'
    expect_text 'internal/proxy/stream.go:13: PROXY_BUFFER: forbidden bytes.Buffer'

    expect_exit 1 sensitive-output logs "$bad"
    for line in 25 26 27 28 29 30 33 35 36; do
        expect_text "output.go:$line: SENSITIVE_OUTPUT:"
    done

    expect_exit 1 public-process-docs docs "$bad"
    for line in 2 3 4; do
        expect_text "docs/guide.md:$line: PUBLIC_DOC_UNIMPLEMENTED:"
    done

    expect_exit 1 aggregate-continues all "$bad"
    expect_text 'internal/proxy/stream.go:11: PROXY_BUFFER:'
    expect_text 'output.go:25: SENSITIVE_OUTPUT:'
    expect_text 'docs/guide.md:2: PUBLIC_DOC_UNIMPLEMENTED:'
    expect_text 'PASS go vet ./...'
    expect_text 'PASS git diff --check'
    expect_text 'FAIL guard: one or more checks failed'

    testfiles=$work/test-files
    make_clean "$testfiles"
    cp "$script_dir/testdata/violations/stream.go.txt" "$testfiles/internal/proxy/stream_test.go"
    cp "$script_dir/testdata/violations/output.go.txt" "$testfiles/output_test.go"
    expect_exit 1 proxy-test-source proxy "$testfiles"
    expect_text 'internal/proxy/stream_test.go:11: PROXY_BUFFER:'
    expect_exit 1 log-test-source logs "$testfiles"
    expect_text 'output_test.go:25: SENSITIVE_OUTPUT:'

    unformatted=$work/unformatted
    make_clean "$unformatted"
    printf '\nfunc Unformatted( ){ }\n' >> "$unformatted/output.go"
    expect_exit 1 bad-gofmt quality "$unformatted"
    expect_text 'PASS go vet ./...'
    expect_text 'FAIL gofmt -l: format the listed files'

    vetbad=$work/vet-error
    make_clean "$vetbad"
    printf '\nfunc BadFormat() {\n\tfmt.Printf("%%d", "synthetic")\n}\n' >> "$vetbad/output.go"
    expect_exit 1 bad-vet quality "$vetbad"
    expect_text 'FAIL go vet ./...: exit status 1'
    expect_text 'PASS gofmt -l'

    diffbad=$work/diff-error
    make_clean "$diffbad"
    git -C "$diffbad" add .
    printf 'synthetic trailing whitespace \n' >> "$diffbad/docs/guide.md"
    expect_exit 1 bad-diff quality "$diffbad"
    expect_text 'docs/guide.md:3: trailing whitespace.'
    expect_text 'FAIL git diff --check: exit status 2'

    git -C "$diffbad" add docs/guide.md
    expect_exit 1 bad-cached-diff quality "$diffbad"
    expect_text 'PASS git diff --check'
    expect_text 'FAIL git diff --cached --check: exit status 2'

    headerbad=$work/missing-header
    make_clean "$headerbad"
    mkdir -p "$headerbad/internal/headercheck"
    printf 'package headercheck\n' > "$headerbad/internal/headercheck/noheader.go"
    expect_exit 1 missing-file-header headers "$headerbad"
    expect_text 'internal/headercheck/noheader.go:1: FILE_HEADER:'
    printf '//go:build !never\n\npackage headercheck\n' > "$headerbad/internal/headercheck/noheader.go"
    expect_exit 1 build-tag-is-not-header headers "$headerbad"
    expect_text 'internal/headercheck/noheader.go:3: FILE_HEADER:'
fi

printf '\nPASS selftest: %s %s cases; all expected exits and locations verified\n' "$passed" "$selection"
