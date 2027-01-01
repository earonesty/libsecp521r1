#!/usr/bin/env bash
set -euo pipefail

build=${1:?usage: report-stack-usage.sh BUILD BACKEND}
backend=${2:?usage: report-stack-usage.sh BUILD BACKEND}
report=$(mktemp)
trap 'rm -f "$report"' EXIT

for target in secp521r1 secp521r1_arithmetic secp521r1_group; do
    for usage in "$build/CMakeFiles/$target.dir/src/"*.su; do
        if [[ ! -s "$usage" ]]; then
            echo "Missing GCC stack usage for $usage" >&2
            exit 1
        fi
        cat "$usage" >> "$report"
    done
done
object=$(find "$build/CMakeFiles/secp521r1.dir/src" -name '*.c.o' -print -quit)
test -n "$object"
elf_class=$(LC_ALL=C readelf -h "$object" | awk '/Class:/ {print $2}')
# See docs/parity.md for the measured peaks and rounding policy.
case "$elf_class/$backend" in
    ELF32/portable) limit=7168 ;;
    ELF64/portable) limit=7424 ;;
    ELF64/wide)     limit=10752 ;;
    *) echo "No stack frame limit for $elf_class/$backend" >&2; exit 1 ;;
esac

{
    printf '### Largest production C stack frames (%s)\n\n' "$backend"
    printf '\x60\x60\x60text\n'
    printf 'Compiler: %s\n' "$("${CC:-gcc}" --version | sed -n '1p')"
    readelf -h "$object" | sed -n '/Class:\|Machine:/p'
    sed -n '/^CMAKE_BUILD_TYPE:STRING=\|^CMAKE_C_FLAGS:STRING=\|^CMAKE_C_FLAGS_RELEASE:STRING=/p' "$build/CMakeCache.txt"
    LC_ALL=C sort -t $'\t' -k2,2nr "$report" | sed -n '1,20p'
    printf '\x60\x60\x60\n\n'
    printf 'Maximum permitted C frame: %s bytes.\n\n' "$limit"
    printf 'GCC reports individual C frames in bytes. Call chains and assembly frames require separate accounting.\n'
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

awk -F '\t' -v limit="$limit" '
    NF != 3 || $2 !~ /^[0-9]+$/ || ($3 != "static" && $3 != "dynamic,bounded") {
        print "Invalid or unbounded stack usage: " $0
        failed = 1
        next
    }
    $2 > limit {
        print "Stack frame exceeds " limit " bytes: " $0
        failed = 1
    }
    END { exit failed }
' "$report" >&2
