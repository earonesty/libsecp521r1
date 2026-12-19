#!/usr/bin/env bash
# Verify the signed tag, build and test its source archive, and sign the archive.
set -euo pipefail

if [[ $# != 2 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Usage: $0 vMAJOR.MINOR.PATCH NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi

tag=$1
output=$2
repo=$(git rev-parse --show-toplevel)
key="$repo/docs/release-signing-key.asc"
verification_dir=$(mktemp -d)
trap 'rm -rf -- "$verification_dir"' EXIT

# Verify the tag, then prepare the isolated public-key ring for asset verification.
fingerprint=$("$repo/tools/verify-release-tag.sh" "$tag")
gpg --homedir "$verification_dir" --batch --import "$key"

# Requiring a new output directory avoids accidentally replacing a signed asset.
mkdir -- "$output"
archive="$output/libsecp521r1-${tag#v}.tar.gz"
git -C "$repo" archive --format=tar.gz --prefix=libsecp521r1/ "refs/tags/$tag" > "$archive"

# Exercise the exact bytes that will be distributed, including installed consumers.
for config in 'portable OFF OFF' 'wide OFF ON' 'wide ON OFF' 'wide ON ON'; do
    read -r backend asm shared <<< "$config"
    "$repo/tools/check-release-archive.sh" "$tag" "$backend" "$asm" "$shared" "$archive"
done

# The private key stays in the maintainer's GPG keyring. GPG prompts when needed.
gpg --local-user "$fingerprint" --armor --detach-sign --output "$archive.asc" "$archive"
gpg --homedir "$verification_dir" --batch --status-fd 1 --verify "$archive.asc" "$archive" \
    > "$verification_dir/archive-status"
grep -F "[GNUPG:] VALIDSIG $fingerprint " "$verification_dir/archive-status"
(
    cd "$output"
    sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256"
    sha256sum --check "$(basename "$archive").sha256"
)
printf 'Verified release archive and signature in %s\n' "$output"
