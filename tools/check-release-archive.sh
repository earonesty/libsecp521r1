#!/usr/bin/env bash
# Build and test the source archive of a commit or release tag on Linux.
# An optional fifth argument supplies the actual release archive to verify.
# A sixth argument supplies the expected version when revision is an object ID.
set -euo pipefail

revision=${1:-HEAD}
backend=${2:-wide}
asm=${3:-ON}
shared=${4:-ON}
release_archive=${5:-}
expected_tag=${6:-}
if [[ -z "$expected_tag" && "$revision" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    expected_tag=$revision
fi
repo=$(git rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

mkdir "$tmp/source"
git --no-replace-objects -C "$repo" -c tar.umask=0002 archive --format=tar.gz --prefix=libsecp521r1/ "$revision" > "$tmp/source.tar.gz"
if [[ -n "$release_archive" ]]; then
    cmp "$release_archive" "$tmp/source.tar.gz"
else
    release_archive="$tmp/source.tar.gz"
fi
tar -xzf "$release_archive" -C "$tmp/source"
source_dir="$tmp/source/libsecp521r1"
build="$tmp/build"
prefix="$tmp/install"

for notice in LICENSE licenses/libsecp256k1-MIT.txt src/x86_64/s2n-bignum/LICENSE \
    src/x86_64/s2n-bignum/NOTICE tests/vectors/LICENSE tests/vectors/README.md; do
    test -s "$source_dir/$notice"
done

cmake -S "$source_dir" -B "$build" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    -DBUILD_SHARED_LIBS="$shared" -DSECP521R1_FIELD_BACKEND="$backend" \
    -DSECP521R1_X86_64_ASM="$asm" -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_INCLUDEDIR=include -DCMAKE_INSTALL_DATADIR=share
cmake --build "$build" --parallel 2
cmake --install "$build" --prefix "$prefix"

licenses="$prefix/share/licenses/libsecp521r1"
cmp "$source_dir/LICENSE" "$licenses/LICENSE"
cmp "$source_dir/licenses/libsecp256k1-MIT.txt" "$licenses/libsecp256k1-MIT.txt"
if [[ "$asm" == ON ]]; then
    cmp "$source_dir/src/x86_64/s2n-bignum/LICENSE" "$licenses/s2n-bignum/LICENSE"
    cmp "$source_dir/src/x86_64/s2n-bignum/NOTICE" "$licenses/s2n-bignum/NOTICE"
else
    test ! -e "$licenses/s2n-bignum"
fi

export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"
version=$(pkg-config --modversion libsecp521r1)
if [[ -n "$expected_tag" ]]; then
    test "$expected_tag" = "v$version"
fi
printf 'Installed release version %s\n' "$version"
"${CC:-cc}" -std=c99 -Werror -I"$prefix/include" -c \
    "$source_dir/tests/install/abi-v0.c" -o "$tmp/abi.o"

if [[ "$shared" == ON ]]; then
    export LC_ALL=C
    readelf -d "$prefix/lib/libsecp521r1.so" | grep -E '\(SONAME\).*\[libsecp521r1\.so\.0\]'
    nm -D --defined-only "$prefix/lib/libsecp521r1.so" | awk '{print $NF}' | sort > "$tmp/exports"
    # Preserve all ABI-generation-0 exports, allowing additive compatible APIs.
    comm -23 "$source_dir/tests/install/abi-v0-symbols.txt" "$tmp/exports" > "$tmp/missing"
    if [[ -s "$tmp/missing" ]]; then
        cat "$tmp/missing" >&2
        exit 1
    fi
    # Ensure that the complete export set also matches the current public header.
    awk '/^SECP521R1_EXPORT / {sub(/\(.*/, ""); sub(/.*[ *]/, ""); print}' \
        "$prefix/include/secp521r1.h" | sort > "$tmp/expected"
    diff -u "$tmp/expected" "$tmp/exports"
fi

cmake -S "$source_dir/tests/install" -B "$tmp/consumer" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$prefix" -DTEST_PKG_CONFIG=ON -DTEST_CXX=ON
cmake --build "$tmp/consumer" --parallel 2
ctest --test-dir "$tmp/consumer" --output-on-failure
