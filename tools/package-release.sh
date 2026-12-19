#!/usr/bin/env bash
# Verify the signed tag, build and test its source archive, and sign the archive.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Usage: $0 vMAJOR.MINOR.PATCH NEW_OUTPUT_DIRECTORY [EXPECTED_TAG_OBJECT_ID]" >&2
    exit 2
fi

tag=$1
output=$2
expected_tag_oid=${3:-}
repo=$(git rev-parse --show-toplevel)
source "$(dirname -- "${BASH_SOURCE[0]}")/release-signing.sh"
verification_dir=$(mktemp -d)
trap 'rm -rf -- "$verification_dir"' EXIT

# Verify the tag, then prepare the isolated public-key ring for asset verification.
release_import_key
release_verify_tag "$tag"
if [[ -n "$expected_tag_oid" && "$tag_oid" != "$expected_tag_oid" ]]; then
    echo "Verified release tag object does not match the approved object" >&2
    exit 1
fi

# Requiring a new output directory avoids accidentally replacing a signed asset.
mkdir -- "$output"
archive="$output/libsecp521r1-${tag#v}.tar.gz"
git --no-replace-objects -C "$repo" -c tar.umask=0002 archive --format=tar.gz --prefix=libsecp521r1/ "$tag_oid" > "$archive"

# Exercise the exact bytes that will be distributed, including installed consumers.
for config in 'portable OFF OFF' 'wide OFF ON' 'wide ON OFF' 'wide ON ON'; do
    read -r backend asm shared <<< "$config"
    "$release_tools/check-release-archive.sh" "$tag_oid" "$backend" "$asm" "$shared" "$archive" "$tag"
done

# The private key stays in the maintainer's GPG keyring. GPG prompts when needed.
gpg --local-user "$release_fingerprint!" --armor --detach-sign --output "$archive.asc" -- "$archive"
release_verify_archive_signature "$archive"
release_compare_archive "$archive"
(
    cd "$output"
    sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256"
    sha256sum --check "$(basename "$archive").sha256"
)
printf 'Verified release archive and signature in %s\nTag object: %s\nSigner: %s\n' "$output" "$tag_oid" "$release_fingerprint"
