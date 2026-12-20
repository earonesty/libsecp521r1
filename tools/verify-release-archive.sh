#!/usr/bin/env bash
# Authenticate a downloaded archive and compare it to the verified tag's source.
set -euo pipefail

if [[ $# != 2 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Usage: $0 vMAJOR.MINOR.PATCH ARCHIVE.tar.gz" >&2
    exit 2
fi

repo=$(git rev-parse --show-toplevel)
source "$(dirname -- "${BASH_SOURCE[0]}")/release-signing.sh"
verification_dir=$(mktemp -d)
trap 'rm -rf -- "$verification_dir"' EXIT
release_import_key
release_verify_tag "$1"
release_verify_archive_signature "$2"
release_compare_archive "$2"
printf '%s %s\n' "$tag_oid" "$release_fingerprint"
