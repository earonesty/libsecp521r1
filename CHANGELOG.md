# Changelog

## Unreleased

## 0.1.0

- First source release of the standalone C99 P-521 library.
- ECDH with fixed-width shared x coordinates and optional derivation callbacks.
- ECDSA signing and verification with deterministic HMAC-SHA-512 nonces,
  arbitrary byte-aligned digest input, strict DER and compact encodings,
  low-S signatures, and key recovery.
- SEC 1 public keys, key and x-only tweaks, keypairs, and preallocated
  contexts with optional caller-seeded blinding.
- Portable and wide C arithmetic backends and optional Linux x86-64
  s2n-bignum acceleration.
- CMake and pkg-config installation for both static and shared libraries.
- MIT licensing, preserved third-party notices, and ABI generation 0.
- Installed-package interoperability and secure integration examples, plus
  differential, sanitizer, native Memcheck and sustained fuzzing checks.
- Arithmetic and fixed-schedule inversion model checks, native wrapper
  verification, and verified assembly proof inputs, including local replay
  of the three pinned upstream HOL Light proofs. Full C-semantics refinement
  and complete caller invariants remain open.
- Signed source tarball distribution with independent tag and archive
  verification.

See the [release contract](docs/releases.md), [public header](include/secp521r1.h),
and [security policy](SECURITY.md) for compatibility and usage details.
