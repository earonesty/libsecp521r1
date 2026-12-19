#!/usr/bin/env bash
# Verify a version tag against the project's release-signing certificate.
set -euo pipefail

if [[ $# != 1 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Usage: $0 vMAJOR.MINOR.PATCH" >&2
    exit 2
fi

repo=$(git rev-parse --show-toplevel)
verification_dir=$(mktemp -d)
trap 'rm -rf -- "$verification_dir"' EXIT

gpg --homedir "$verification_dir" --batch --import "$repo/docs/release-signing-key.asc" >&2
fingerprint=$(gpg --homedir "$verification_dir" --batch --with-colons --fingerprint --list-keys |
    awk -F: '$1 == "fpr" { print $10; exit }')
test -n "$fingerprint"
if ! GNUPGHOME="$verification_dir" git -C "$repo" -c gpg.format=openpgp -c gpg.program=gpg \
    verify-tag --raw "refs/tags/$1" 2> "$verification_dir/status"; then
    cat "$verification_dir/status" >&2
    exit 1
fi
if ! grep -Fq "[GNUPG:] VALIDSIG $fingerprint " "$verification_dir/status"; then
    echo "Release tag was not signed by the maintained release key" >&2
    exit 1
fi
printf '%s\n' "$fingerprint"
