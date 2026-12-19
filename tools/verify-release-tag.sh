#!/usr/bin/env bash
# Verify a version tag with the independently trusted release certificate.
set -euo pipefail

if [[ $# != 1 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Usage: $0 vMAJOR.MINOR.PATCH" >&2
    exit 2
fi

repo=$(git rev-parse --show-toplevel)
source "$(dirname -- "${BASH_SOURCE[0]}")/release-signing.sh"
verification_dir=$(mktemp -d)
trap 'rm -rf -- "$verification_dir"' EXIT
release_import_key
release_verify_tag "$1"
printf '%s %s\n' "$tag_oid" "$release_fingerprint"
