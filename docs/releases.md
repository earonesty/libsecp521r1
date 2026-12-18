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

## Publishing a release

Review the release notes, confirm the version in `CMakeLists.txt`, check
that the ABI generation reflects any incompatible changes, and review the
[security policy](../SECURITY.md) and verification evidence before tagging.
A release tag uses the form `v0.1.0` and must match the source version.

Run the [CI workflow](../.github/workflows/ci.yml) and the
[release archive workflow](../.github/workflows/release-archive.yml) against
the candidate. The latter builds a fresh Git source archive, checks license
notices and shared-library exports, and runs the installed CMake,
pkg-config and C++ consumers. It covers static and shared builds, including
assembly-enabled and C-only configurations. The tag workflow repeats the
archive checks against the tagged revision. On Linux x86-64, reproduce the
checks locally with these commands after committing the candidate.

```sh
tools/check-release-archive.sh HEAD portable OFF OFF
tools/check-release-archive.sh HEAD wide OFF ON
tools/check-release-archive.sh HEAD wide ON OFF
tools/check-release-archive.sh HEAD wide ON ON
```

Once the candidate has been approved, tag that exact revision and publish
the source archive and release notes on GitHub. Confirm that the tag's
archive workflow passes before marking the release ready for use.
