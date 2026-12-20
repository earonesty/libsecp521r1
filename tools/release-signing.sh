#!/usr/bin/env bash
# Shared verification routines. Source only from an independently trusted checkout.

release_fingerprint=35CAF717AA45CDB7CABD9D68239E43AA632BF8BF
release_tools=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

release_import_key() {
    gpg --homedir "$verification_dir" --batch --import "$release_tools/../docs/release-signing-key.asc" >&2
    local fingerprint
    fingerprint=$(gpg --homedir "$verification_dir" --batch --with-colons --fingerprint --list-keys |
        awk -F: '$1 == "pub" { primary=1; next } primary && $1 == "fpr" { print $10; primary=0 }')
    if [[ "$fingerprint" != "$release_fingerprint" ]]; then
        echo "Release certificate does not match the trusted fingerprint" >&2
        return 1
    fi
}

release_check_signer() {
    if ! grep -Fq "[GNUPG:] VALIDSIG $release_fingerprint " "$verification_dir/status"; then
        echo "Signature was not made by the maintained release key" >&2
        return 1
    fi
}

release_verify_tag() {
    local tag=$1 object type name
    tag_oid=$(git --no-replace-objects -C "$repo" rev-parse --verify "refs/tags/$tag^{tag}")
    git --no-replace-objects -C "$repo" cat-file tag "$tag_oid" > "$verification_dir/tag"
    {
        read -r object
        read -r type
        read -r name
    } < "$verification_dir/tag"
    if [[ "$object" != object\ * || "$type" != 'type commit' || "$name" != "tag $tag" ]] ||
        [[ $(git --no-replace-objects -C "$repo" cat-file -t "${object#object }") != commit ]]; then
        echo "Release tag must directly identify a commit and have the requested signed tag name" >&2
        return 1
    fi
    if ! GNUPGHOME="$verification_dir" git --no-replace-objects -C "$repo" -c gpg.format=openpgp -c gpg.program=gpg \
        verify-tag --raw "$tag_oid" 2> "$verification_dir/status"; then
        cat "$verification_dir/status" >&2
        return 1
    fi
    release_check_signer
}

release_verify_archive_signature() {
    local archive=$1
    gpg --homedir "$verification_dir" --batch --status-fd 1 --verify -- "$archive.asc" "$archive" \
        > "$verification_dir/status"
    release_check_signer
}

release_compare_archive() {
    local archive=$1
    # Compare the tar streams, allowing independent gzip implementations.
    git --no-replace-objects -C "$repo" -c tar.umask=0002 archive --format=tar --prefix=libsecp521r1/ "$tag_oid" > "$verification_dir/expected.tar"
    gzip -dc -- "$archive" > "$verification_dir/actual.tar"
    cmp "$verification_dir/expected.tar" "$verification_dir/actual.tar"
}
