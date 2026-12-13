#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    printf 'Usage: %s UPSTREAM_CHECKOUT BUILD_DIRECTORY\n' "$0" >&2
    exit 2
fi

expected=6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d
actual=$(git -C "$1" rev-parse HEAD)
if [ "$actual" != "$expected" ] ||
    [ -n "$(git -C "$1" status --porcelain --untracked-files=all)" ]; then
    printf 'Expected a clean libsecp256k1 checkout at %s; found %s.\n' "$expected" "$actual" >&2
    exit 1
fi

mkdir -p "$2"
build=$(cd "$2" && pwd -P)
printf 'libsecp256k1 %s\n' "$actual"
cmake -S "$1" -B "$build" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_RUNTIME_OUTPUT_DIRECTORY="$build/bin" \
    -DSECP256K1_BUILD_TESTS=ON -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=ON \
    -DSECP256K1_BUILD_EXAMPLES=ON -DSECP256K1_BUILD_BENCHMARK=ON \
    -DSECP256K1_ENABLE_MODULE_RECOVERY=ON \
    -DSECP256K1_ENABLE_MODULE_ECDH=ON -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON \
    -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_ENABLE_MODULE_MUSIG=ON \
    -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON -DSECP256K1_ENABLE_MODULE_SILENTPAYMENTS=ON
cmake --build "$build" --parallel "${JOBS:-2}"
ctest --test-dir "$build" --parallel "${JOBS:-2}" --output-on-failure
"$build/bin/bench" ecdsa keygen ecdh recover
