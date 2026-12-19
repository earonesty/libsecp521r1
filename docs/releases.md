# Release contract

## Version and compatibility

The first planned source release is `0.1.0`. During the 0.x series we may
make source-incompatible changes in a minor release. Patch releases retain
source and binary compatibility. Additive public APIs may appear in minor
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
static, shared, assembly-enabled and C-only builds. Its tag run verifies the signature with the maintained public certificate
and repeats the checks against the exact tagged revision. Review the security evidence and
resolve reproducible signals before releasing.

## Signing and publishing

The dedicated OpenPGP release-signing certificate is
[release-signing-key.asc](release-signing-key.asc). Its primary fingerprint is
`35CAF717AA45CDB7CABD9D68239E43AA632BF8BF`. Maintainers keep the corresponding
private key in their local GPG keyring. Confirm this fingerprint independently
when establishing trust in the key.

On Linux, after the release preparation PR is approved and merged, create a
signed version tag at that exact approved commit. For the initial release:

```sh
git tag -s -u 35CAF717AA45CDB7CABD9D68239E43AA632BF8BF \
    -m "libsecp521r1 0.1.0" v0.1.0 <release-commit>
tools/verify-release-tag.sh v0.1.0
tools/package-release.sh v0.1.0 dist-0.1.0
```

The packaging script verifies the tag with the project's public key, creates
an archive from the tag, tests the exact archive in all four install
configurations, and generates and verifies its detached signature and SHA-256
checksum. It requires GPG, Git, CMake, a C and C++ toolchain, OpenSSL 3 development
headers, pkg-config and GNU binutils. Use a new output directory for each
attempt. The signing key may require interactive passphrase entry.

Push the tag and wait for the tag CI and archive checks to pass. Then create
the GitHub release with the reviewed changelog entry and these three assets:

```sh
git push origin v0.1.0
gh release create v0.1.0 --verify-tag --title "libsecp521r1 0.1.0" \
    --notes-file release-notes.md \
    dist-0.1.0/libsecp521r1-0.1.0.tar.gz \
    dist-0.1.0/libsecp521r1-0.1.0.tar.gz.asc \
    dist-0.1.0/libsecp521r1-0.1.0.tar.gz.sha256
```

Use the published, signed tarball for distribution and verify downloaded
assets before building. The public certificate can be imported with
`gpg --import docs/release-signing-key.asc`. Verify the detached signature
with `gpg --verify libsecp521r1-0.1.0.tar.gz.asc libsecp521r1-0.1.0.tar.gz`
and the Git tag with `git tag -v v0.1.0`.

After a regular release, open a cleanup PR that adds an Unreleased changelog
section and advances the development version to the next patch. Keep old
release tags immutable. Cut maintenance releases from the applicable release
branch when users need compatible fixes. Plan regular releases approximately
quarterly, adjusting for available review and security evidence.
