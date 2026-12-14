#!/bin/sh
set -eu

expected=6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d
if [ "$#" -eq 1 ] && [ "$1" = --revision ]; then
    printf '%s\n' "$expected"
    exit 0
fi

benchmarks=ON
if [ "${1:-}" = --ci ]; then
    benchmarks=OFF
    shift
fi
if [ "$#" -ne 2 ]; then
    printf 'Usage: %s [--ci] UPSTREAM_CHECKOUT BUILD_DIRECTORY\n       %s --revision\n' "$0" "$0" >&2
    exit 2
fi

actual=$(git -C "$1" rev-parse HEAD)
if [ "$actual" != "$expected" ] ||
    [ -n "$(git -C "$1" status --porcelain --untracked-files=all)" ]; then
    printf 'Expected a clean libsecp256k1 checkout at %s; found %s.\n' "$expected" "$actual" >&2
    exit 1
fi

mkdir -p "$2"
build=$(cd "$2" && pwd -P)
source=$1
set --
if [ "$benchmarks" = OFF ]; then
    set -- -DSECP256K1_VALGRIND=ON -DSECP256K1_BUILD_CTIME_TESTS=ON
fi
printf 'libsecp256k1 %s\n' "$actual"
cmake -S "$source" -B "$build" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_RUNTIME_OUTPUT_DIRECTORY="$build/bin" \
    -DSECP256K1_BUILD_TESTS=ON -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=ON \
    -DSECP256K1_BUILD_EXAMPLES=ON -DSECP256K1_BUILD_BENCHMARK="$benchmarks" \
    -DSECP256K1_ENABLE_MODULE_RECOVERY=ON \
    -DSECP256K1_ENABLE_MODULE_ECDH=ON -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON \
    -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_ENABLE_MODULE_MUSIG=ON \
    -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON -DSECP256K1_ENABLE_MODULE_SILENTPAYMENTS=ON "$@"
cmake --build "$build" --parallel "${JOBS:-2}"
ctest --test-dir "$build" --parallel "${JOBS:-2}" --output-on-failure
if [ "$benchmarks" = ON ]; then
    "$build/bin/bench" ecdsa keygen ecdh recover
else
    valgrind --tool=memcheck --track-origins=yes --error-exitcode=1 "$build/bin/ctime_tests"
fi
