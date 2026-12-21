#!/usr/bin/env bash
set -euo pipefail

build=${1:?usage: report-stack-usage.sh BUILD BACKEND}
backend=${2:?usage: report-stack-usage.sh BUILD BACKEND}
report=$(mktemp)
trap 'rm -f "$report"' EXIT

for target in secp521r1 secp521r1_arithmetic secp521r1_group; do
    find "$build/CMakeFiles/$target.dir/src" -name '*.su' -exec cat {} + >> "$report"
done
test -s "$report"
object=$(find "$build/CMakeFiles/secp521r1.dir/src" -name '*.c.o' -print -quit)
test -n "$object"

{
    printf '### Largest production C stack frames (%s)\n\n' "$backend"
    printf '\x60\x60\x60text\n'
    printf 'Compiler: %s\n' "$("${CC:-gcc}" --version | sed -n '1p')"
    readelf -h "$object" | sed -n '/Class:\|Machine:/p'
    sed -n '/^CMAKE_BUILD_TYPE:STRING=\|^CMAKE_C_FLAGS:STRING=\|^CMAKE_C_FLAGS_RELEASE:STRING=/p' "$build/CMakeCache.txt"
    LC_ALL=C sort -t $'\t' -k2,2nr "$report" | sed -n '1,20p'
    printf '\x60\x60\x60\n\n'
    printf 'GCC reports individual C frames in bytes. Call chains and assembly frames require separate accounting.\n'
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
