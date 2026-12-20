#!/usr/bin/env bash
# Exercise signed release verification with disposable signing keys only.
set -euo pipefail

source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
export GNUPGHOME="$tmp/keys"
mkdir -m 700 "$GNUPGHOME"
trap 'gpgconf --homedir "$GNUPGHOME" --kill gpg-agent; rm -rf -- "$tmp"' EXIT

gpg --batch --passphrase '' --quick-generate-key 'Release test <release@example.invalid>' ed25519 sign 0
gpg --batch --passphrase '' --quick-generate-key 'Other test <other@example.invalid>' ed25519 sign 0
fingerprint() {
    gpg --batch --with-colons --fingerprint --list-keys "$1" | awk -F: '$1 == "fpr" { print $10; exit }'
}
trusted=$(fingerprint release@example.invalid)
other=$(fingerprint other@example.invalid)
mkdir -p "$tmp/trusted/tools" "$tmp/trusted/docs" "$tmp/repo" "$tmp/bin"
cp "$source_root"/tools/{release-signing,verify-release-tag,verify-release-archive,package-release,check-release-archive}.sh "$tmp/trusted/tools/"
# Replace the pin only in the disposable trusted verifier; production remains pinned.
sed -i "s/^release_fingerprint=.*/release_fingerprint=$trusted/" "$tmp/trusted/tools/release-signing.sh"
gpg --batch --armor --export "$trusted" > "$tmp/trusted/docs/release-signing-key.asc"
tools="$tmp/trusted/tools"
cd "$tmp/repo"
git init -q
git config user.name 'Release test'
git config user.email release@example.invalid
git config gpg.format openpgp
git config gpg.program gpg
printf 'approved source\n' > source.txt
git add source.txt
git commit -qm approved
git tag -s -u "$trusted!" -m original v0.1.0
original=$(git rev-parse refs/tags/v0.1.0)
[[ $("$tools/verify-release-tag.sh" v0.1.0) == "$original $trusted" ]]

reject() {
    if "$@"; then
        echo "Expected verification failure: $*" >&2
        exit 1
    fi
}

git update-ref refs/tags/v0.1.1 "$original"
reject "$tools/verify-release-tag.sh" v0.1.1
git tag -s -u "$other!" -m wrong-signer v0.1.2
reject "$tools/verify-release-tag.sh" v0.1.2
git tag -s -u "$trusted!" -m nested v0.1.3 v0.1.0
reject "$tools/verify-release-tag.sh" v0.1.3
git tag v0.1.4
reject "$tools/verify-release-tag.sh" v0.1.4
# Replacing the certificate must not change the independent pin.
gpg --batch --armor --export "$other" > "$tmp/trusted/docs/release-signing-key.asc"
reject "$tools/verify-release-tag.sh" v0.1.2
gpg --batch --armor --export "$trusted" > "$tmp/trusted/docs/release-signing-key.asc"

printf 'different source\n' > source.txt
git commit -qam different
git tag -f -s -u "$trusted!" -m moved v0.1.0
moved=$(git rev-parse refs/tags/v0.1.0)
git update-ref refs/tags/v0.1.0 "$original"
export REAL_GIT=$(command -v git) MOVED_TAG_OID="$moved" ORIGINAL_TAG_OID="$original"
# Simulate an unrelated writer moving the tag immediately after verification.
cat > "$tmp/bin/git" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
"$REAL_GIT" "$@"
for argument in "$@"; do
    if [[ "$argument" == verify-tag ]]; then
        "$REAL_GIT" update-ref refs/tags/v0.1.0 "$MOVED_TAG_OID"
        break
    fi
done
WRAPPER
# Replace the package build with a narrow fixture checking the actual arguments
# and bytes; the real archive checker is exercised separately by the CI matrix.
cat > "$tools/check-release-archive.sh" <<'CHECKER'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == "$ORIGINAL_TAG_OID" && "$6" == v0.1.0 ]]
[[ $(git rev-parse refs/tags/v0.1.0) == "$MOVED_TAG_OID" ]]
expected=$(mktemp)
trap 'rm -f -- "$expected"' EXIT
git -c tar.umask=0002 archive --format=tar.gz --prefix=libsecp521r1/ "$1" > "$expected"
cmp "$expected" "$5"
CHECKER
chmod +x "$tmp/bin/git" "$tools/check-release-archive.sh"
reject "$tools/package-release.sh" v0.1.0 "$tmp/missing-object"
reject "$tools/package-release.sh" v0.1.0 "$tmp/empty-object" ''
[[ ! -e "$tmp/missing-object" && ! -e "$tmp/empty-object" ]]
reject "$tools/package-release.sh" v0.1.0 "$tmp/wrong-object" "$moved"
[[ ! -e "$tmp/wrong-object" ]]
PATH="$tmp/bin:$PATH" "$tools/package-release.sh" v0.1.0 "$tmp/dist" "$original"
archive="$tmp/dist/libsecp521r1-0.1.0.tar.gz"
[[ $(git rev-parse refs/tags/v0.1.0) == "$moved" ]]
reject "$tools/verify-release-archive.sh" v0.1.0 "$archive"
git update-ref refs/tags/v0.1.0 "$original"
[[ $("$tools/verify-release-archive.sh" v0.1.0 "$archive") == "$original $trusted" ]]
# A valid signature from another key must not authenticate the archive.
gpg --batch --yes --local-user "$other!" --armor --detach-sign --output "$archive.asc" "$archive"
reject "$tools/verify-release-archive.sh" v0.1.0 "$archive"
# A different tag's genuinely signed archive must fail the source comparison.
git -c tar.umask=0002 archive --format=tar.gz --prefix=libsecp521r1/ "$moved" > "$archive"
gpg --batch --yes --local-user "$trusted!" --armor --detach-sign --output "$archive.asc" "$archive"
reject "$tools/verify-release-archive.sh" v0.1.0 "$archive"
echo 'Release signing regressions passed'
