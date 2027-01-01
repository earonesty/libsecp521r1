# Release contract

## Version and compatibility

The first source release was [0.1.0](https://github.com/earonesty/libsecp521r1/releases/tag/v0.1.0).
During the 0.x series we may make source-incompatible changes in a minor
release. Patch releases retain source and binary compatibility.
Additive public APIs may appear in minor
releases. Check the release notes for changes when updating an application.
The installed CMake package uses exact-version matching when a version is
requested, and pkg-config reports the project version.

The shared-library ABI generation starts at `0` (ELF SONAME
`libsecp521r1.so.0`). It is independent of the source version. Increment
`SOVERSION` for any incompatible binary change, including removal or
incompatible alteration of an exported function, a change to its calling
convention, or a change to a public value's size or alignment. Retain old
symbols when evolving a generation. On platforms where the shared-library
file name does not encode the ABI generation, ship the matching headers and
shared library together. Rebuild consumers against the new headers when
switching ABI generations. Static library consumers must relink to update.

These opaque public values have the following sizes and byte alignment in
ABI generation 0.

| Public type | Size (bytes) | Alignment (bytes) |
| --- | ---: | ---: |
| `secp521r1_pubkey` | 132 | 1 |
| `secp521r1_xonly_pubkey` | 132 | 1 |
| `secp521r1_keypair` | 198 | 1 |
| `secp521r1_ecdsa_signature` | 132 | 1 |

The public function signatures and numeric constants in
[`secp521r1.h`](../include/secp521r1.h) are part of the contract. The baseline
[exported symbols](../tests/install/abi-v0-symbols.txt) and
[size, alignment and constant checks](../tests/install/abi-v0.c) are checked
against installed packages. The internal contents of each opaque value may
change. Use the public serialization functions for storage and exchange.
Recreate live objects when changing the loaded library. Query context size
and alignment at runtime, including after an update. Context memory is
owned by the caller and is valid only with the library that created it.

## Licensing and packaged notices

The project's code is distributed under the [MIT License](../LICENSE).
The [libsecp256k1 attribution](../licenses/libsecp256k1-MIT.txt) records
upstream sources used as implementation references. The vendored s2n-bignum
[assembly license and notices](../src/x86_64/s2n-bignum/README.md) remain
with the source archive. The [Wycheproof test-vector license](../tests/vectors/LICENSE)
and [provenance](../tests/vectors/README.md) remain with the fixtures.

The install includes the project MIT license and libsecp256k1 attribution
under `${CMAKE_INSTALL_DATADIR}/licenses/libsecp521r1`. Builds that include
s2n-bignum assembly also install its license and notice in the `s2n-bignum`
subdirectory. Test fixtures are distributed in the source archive.

## Release preparation

We publish source releases from reviewed commits. The version in `CMakeLists.txt`
and ABI generation must match the release notes. For a regular release, open a
preparation PR that finalizes the changelog and records the compatibility
assessment. Review every change since the previous release. A maintenance
release starts from the appropriate release branch and backports compatible
fixes. Once the first release exists, compare public headers and exported types
and symbols against the preceding supported release, in addition to the ABI
baseline checks.

Run the [CI workflow](../.github/workflows/ci.yml),
[release archive workflow](../.github/workflows/release-archive.yml), and
[release validation procedure](release-validation.md) against the candidate.
Include the [assembly proof-input checks](assembly-proof.md) when applicable.
The archive workflow extracts a fresh Git archive, verifies notices and ABI
metadata, and exercises the installed CMake, pkg-config and C++ consumers across
static, shared, assembly-enabled and C-only builds. Its tag-push run repeats
functional checks on the tagged revision. To establish signer trust independently,
run the workflow manually from the reviewed `main` branch with the release tag
input. That run verifies the tag with the trusted workflow checkout's certificate
and pinned fingerprint before testing the immutable tag object in all four
configurations. Review the security evidence and resolve reproducible signals
before releasing.

## Signing and publishing

The dedicated OpenPGP release-signing certificate is
[release-signing-key.asc](release-signing-key.asc). Its primary fingerprint is
`35CAF717AA45CDB7CABD9D68239E43AA632BF8BF`. Maintainers keep the corresponding
private key in their local GPG keyring. Confirm this fingerprint independently
when establishing trust in the key. Obtain the verifier, its pinned
fingerprint and the certificate from an independently trusted, reviewed `main`
commit. Keep that checkout when verifying or packaging a candidate tag.
The candidate tag's own scripts or certificate cannot establish signer trust.

Before creating the first version tag on GitHub, configure an active tag
ruleset in the repository's Settings under Rulesets. Target version tags
with the pattern `v[0-9]*.[0-9]*.[0-9]*`, enable **Restrict updates** and
**Restrict deletions**, leave **Restrict creations** disabled, and leave
the bypass list empty. Confirm that the ruleset is active, matches the
intended release tag, has no exclusions for it, and permits creation of new
version tags. GitHub provides these rules
for public repositories on its Free plan. See the [GitHub ruleset setup
and targeting instructions](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository).

Before pushing each version tag and again immediately before publication,
inspect the effective repository ruleset to confirm that the tag is covered
by active update and deletion restrictions with no bypass actors. Keep
those rules enforced throughout publication and thereafter. Do not proceed
with release publication if these protections are missing or if the ruleset
can be bypassed. This protects the tag between verification and upload, since
`gh release create --verify-tag` checks the tag's existence, while the signed
object is authenticated by the independent verification steps. Repository
administrators must preserve the ruleset during this process.

Run the maintainer commands below in the same Bash session on a 64-bit
Linux x86-64 host with GCC or Clang. The packaging tests explicitly enable
x86-64 assembly in two configurations, so confirm this host and toolchain
are available before creating a tag. Install GPG, Git, CMake, a C and C++
toolchain, OpenSSL 3 development headers, pkg-config and GNU binutils for
packaging. Use an authenticated Git remote for the canonical repository,
and explicitly select the same GitHub repository for every `gh` command. After the release
preparation PR is approved and merged, record its full approved commit ID.
Use exactly one finalized changelog heading of the form `## MAJOR.MINOR.PATCH`
followed by nonempty notes for that version. Remove the `(planned)` suffix
when finalizing. Extract and review that entry before creating the signed
version tag at the exact approved commit. For the initial release:

```bash
set -euo pipefail
release_repo=github.com/earonesty/libsecp521r1
approved_commit="<full-approved-release-commit-id>"
release_tag=v0.1.0
output_dir="dist-${release_tag#v}"

check_release_remote() {
    local fetch_url push_url url
    fetch_url=$(git remote get-url --all origin)
    push_url=$(git remote get-url --push --all origin)
    for url in "$fetch_url" "$push_url"; do
        case "${url%.git}" in
            "https://${release_repo}"|"ssh://git@${release_repo}"|"git@github.com:${release_repo#github.com/}") ;;
            *) echo "Origin must target the canonical release repository" >&2; return 1 ;;
        esac
    done
}

check_release_remote
test "$(git --no-replace-objects rev-parse --verify "$approved_commit^{commit}")" = "$approved_commit"
tools/release-notes.sh "$approved_commit" "$release_tag" > release-notes.md
test -s release-notes.md
```

Review `release-notes.md` before proceeding in the same Bash session:

```bash
git tag -s -u '35CAF717AA45CDB7CABD9D68239E43AA632BF8BF!' \
    -m "libsecp521r1 ${release_tag#v}" "$release_tag" "$approved_commit"
verified=$(tools/verify-release-tag.sh "$release_tag")
read -r tag_oid signer <<< "$verified"
test "$signer" = 35CAF717AA45CDB7CABD9D68239E43AA632BF8BF
test "$(git --no-replace-objects rev-parse --verify "$tag_oid^{commit}")" = "$approved_commit"
package_attempt() {
    packaged_output_dir=
    if tools/package-release.sh "$release_tag" "$output_dir" "$tag_oid"; then
        packaged_output_dir=$output_dir
    else
        echo 'Packaging failed; correct the problem and retry in a new output directory.' >&2
    fi
}
package_attempt
```

The packaging script verifies the signed tag name, commit target and pinned
signer, resolves the tag object once, checks it against the approved tag
object ID required above, creates an archive from that object,
tests the exact archive in all four install configurations, and generates and
verifies its detached signature and SHA-256 checksum. Record the printed tag
object ID and signer for publication. If packaging fails, resume with the
same Bash session with the same approved commit, release tag and verified tag
object ID. Set `output_dir` to a new directory and rerun `package_attempt`.
The function records the successful output directory and leaves the session
available for a retry. Keep `output_dir` set to that successful attempt for
publication. The signing key may require
interactive passphrase entry. For each
subsequent release, set `release_tag` to its version and use the same procedure
to extract and verify only that version's finalized changelog entry.

Push the verified tag object and dispatch independent verification from
reviewed `main`:

```bash
test -n "$packaged_output_dir"
test "$output_dir" = "$packaged_output_dir"
check_release_remote
test "$(git --no-replace-objects rev-parse --verify "refs/tags/$release_tag^{tag}")" = "$tag_oid"
git push origin "$tag_oid:refs/tags/$release_tag"
gh workflow run release-archive.yml --repo "$release_repo" --ref main -f release_tag="$release_tag"
```

Wait for tag CI and the manually dispatched workflow to pass, including its
signature verification job and all four archive jobs. Confirm the dispatch's
workflow commit is independently reviewed and trusted. Compare its verified
object ID and signer against the packaging output. Tag-push CI alone does not
establish signature trust. Immediately before publication, verify the exact
asset signature and archive contents against the signed tag object, and check
that the remote tag still has that same object ID. Only proceed if every check
succeeds, effective tag protection is confirmed, and the verification output
matches the trusted workflow run:

```bash
set -euo pipefail
test -n "$packaged_output_dir"
test "$output_dir" = "$packaged_output_dir"
check_release_remote
# Substitute the exact tag object ID from the trusted workflow's verify job.
expected_tag_oid="<verified-tag-object-id>"
archive_name="libsecp521r1-${release_tag#v}.tar.gz"
archive="$output_dir/$archive_name"
verified=$(tools/verify-release-archive.sh "$release_tag" "$archive")
read -r tag_oid signer <<< "$verified"
test "$signer" = 35CAF717AA45CDB7CABD9D68239E43AA632BF8BF
test "$tag_oid" = "$expected_tag_oid"
test "$(git --no-replace-objects rev-parse --verify "$tag_oid^{commit}")" = "$approved_commit"
remote=$(git ls-remote --refs origin "refs/tags/$release_tag")
read -r remote_oid remote_ref <<< "$remote"
test "$remote_oid" = "$tag_oid"
test "$remote_ref" = "refs/tags/$release_tag"
(cd "$output_dir" && sha256sum --check "$archive_name.sha256")
test -s release-notes.md
tools/release-notes.sh "$approved_commit" "$release_tag" | cmp - release-notes.md
gh release create "$release_tag" --repo "$release_repo" --verify-tag --title "libsecp521r1 ${release_tag#v}" \
    --notes-file release-notes.md \
    "$archive" "$archive.asc" "$archive.sha256"

# Check the published tag and download the exact assets before announcing.
check_release_remote
remote=$(git ls-remote --refs origin "refs/tags/$release_tag")
read -r remote_oid remote_ref <<< "$remote"
test "$remote_oid" = "$expected_tag_oid"
test "$remote_ref" = "refs/tags/$release_tag"
published=$(mktemp -d)
gh release download "$release_tag" --repo "$release_repo" --pattern "$archive_name*" --dir "$published"
for file in "$archive" "$archive.asc" "$archive.sha256"; do
    cmp -- "$file" "$published/$(basename -- "$file")"
done
verified=$(tools/verify-release-archive.sh "$release_tag" "$published/$archive_name")
read -r tag_oid signer <<< "$verified"
test "$tag_oid" = "$expected_tag_oid"
test "$signer" = 35CAF717AA45CDB7CABD9D68239E43AA632BF8BF
(cd "$published" && sha256sum --check "$archive_name.sha256")
```

Confirm all post-publication checks pass before announcing the release.
If any check fails, investigate and resolve the discrepancy before directing
users to the assets. Preserve published version tags.

Use the published, signed tarball for distribution. From an independently
trusted checkout of the reviewed verification tools and certificate, fetch the
release tag without checking out its contents. Download the tarball and its
`.asc` and `.sha256` files into a local directory and verify in Bash before
building:

```bash
set -euo pipefail
release_repo=github.com/earonesty/libsecp521r1
git fetch --no-tags "https://${release_repo}.git" refs/tags/v0.1.0:refs/tags/v0.1.0
# Download assets from the same explicitly selected repository.
download=$(mktemp -d)
gh release download v0.1.0 --repo "$release_repo" --pattern 'libsecp521r1-0.1.0.tar.gz*' --dir "$download"
archive="$download/libsecp521r1-0.1.0.tar.gz"
verified=$(tools/verify-release-archive.sh v0.1.0 "$archive")
read -r tag_oid signer <<< "$verified"
test "$signer" = 35CAF717AA45CDB7CABD9D68239E43AA632BF8BF
```

The verifier uses an isolated keyring, checks the actual `VALIDSIG` signer of
both signatures against the pinned fingerprint, and compares the decompressed
tar stream with `git archive --format=tar --prefix=libsecp521r1/` of the verified
immutable tag object (with `tar.umask=0002`). An unrelated archive signed by the
same key fails this comparison. Use a clean checkout without local archive
attribute overrides; if a different Git implementation produces different tar
bytes, investigate the discrepancy before building. The SHA-256 file is an
additional transfer-integrity check and does not establish authenticity.

After a regular release, open a cleanup PR that adds an Unreleased changelog
section and advances the development version to the next patch. Keep old
release tags immutable. Cut maintenance releases from the applicable release
branch when users need compatible fixes. Plan regular releases approximately
quarterly, adjusting for available review and security evidence.
