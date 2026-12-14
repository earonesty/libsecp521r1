# libsecp521r1

A standalone C library under development for the NIST P-521 elliptic curve
(secp521r1). The project uses Bitcoin Core's libsecp256k1 as its engineering
reference for APIs, implementation review, security testing, build support, and
documentation.

The current public C API covers private-key validation and tweaks, public-key
creation, comparison, sorting, combination and tweaks, compressed and uncompressed SEC 1 encoding,
raw SEC 1 ECDH, ECDH with a protocol-supplied derivation callback, and
ECDSA signing, verification, and recovery for precomputed digests.
ECDSA uses HMAC-SHA-512 for deterministic nonces by default and accepts a
caller-supplied nonce function for protocols that need one. Signatures use
compact or strict DER encoding and low-S normalization. Recoverable
signatures carry a separate recovery identifier. See the [public header](include/secp521r1.h) for input
lengths and failure behavior. Release verification is pending and the
development API may change.

The API also supports 66-byte x-only public keys and keypairs. An x-only
key represents the point with even y. Converting a full public key reports
its original parity, and an additive tweak returns a full public key so
the result's parity is available. Keypairs hold a private scalar and its
public key. Clear each copy with `secp521r1_keypair_clear` after use.

For blinding during secret operations, create a preallocated context, seed it
with 32 fresh bytes from a cryptographic RNG, and use the context-aware
entry points. A preallocated context can be cloned into separate storage
and reseeded independently. Context randomization preserves public keys,
shared secrets, and deterministic signatures. [Context and blinding details](docs/parity.md#context-blinding)

Build and run the tests with CMake 3.22 or newer, a C99 compiler, and OpenSSL 3
development headers. OpenSSL is used by the test executable.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The test suites use OpenSSL for differential checks and include all 1,521
[pinned Wycheproof P-521 ECDH, DER ECDSA, and compact ECDSA cases](tests/vectors/README.md).

CMake selects the wide field backend when the compiler provides an unsigned
128-bit integer type. It otherwise uses the portable C99 backend. Set
`-DSECP521R1_FIELD_BACKEND=portable` or `-DSECP521R1_FIELD_BACKEND=wide`
to select a backend explicitly. CI exercises both.

Wide builds with GCC or Clang on Linux x86-64 include assembly for field
inversion and variable-base multiplication. Point multiplication uses
assembly on CPUs with BMI2 and ADX, and uses the C point formulas on
other CPUs. Set `-DSECP521R1_X86_64_ASM=OFF` for a C-only build.
[Architecture and benchmark details](docs/parity.md#linux-x86-64-assembly)

To also check whether the compiled arithmetic operations branch or address memory
based on secret operands, install Valgrind with its development headers and add
`-DSECP521R1_CTIME_TESTS=ON` to the CMake configuration command.

The [timing checks](docs/parity.md#statistical-timing) collect and analyze
fixed-versus-random traces for signing, ECDH, key creation, and keypair tweaks.
See the [security policy](SECURITY.md) for secret input handling and private
reporting.

Enable `SECP521R1_BENCHMARKS` to build the paired OpenSSL comparisons for
[ECDSA signing and verification](docs/parity.md#paired-openssl-ecdsa-benchmark)
and [raw ECDH](docs/parity.md#openssl-p-521-ecdh-target).

With Clang, its libFuzzer and sanitizer runtimes, and Python 3, use a separate
build directory to fuzz both encodings and public operations under
AddressSanitizer and UndefinedBehaviorSanitizer.

```sh
CC=clang cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug -DSECP521R1_FUZZ_TESTS=ON
cmake --build build-fuzz --parallel
ctest --test-dir build-fuzz -R fuzz_ --output-on-failure
```

These commands run longer sessions with the same starting corpora.

```sh
python3 tools/fuzz-encodings.py build-fuzz/fuzz_encodings -seed=521 -max_total_time=300
python3 tools/fuzz-encodings.py build-fuzz/fuzz_operations --operations -seed=521 -max_len=229 -max_total_time=300
```

## Install and link

Use `-DBUILD_SHARED_LIBS=ON` for a shared library and
`-DBUILD_TESTING=OFF` to build without the OpenSSL test dependency.

```sh
cmake --install build --prefix "$PWD/build/install"
```

Consumers can add the installation prefix to `CMAKE_PREFIX_PATH` and link
against the CMake target `secp521r1::secp521r1`. The installation also provides
the `libsecp521r1` pkg-config module.

- [Public-key encoding](examples/pubkey.c) creates and serializes a compressed SEC 1 key.
- [Raw ECDH](examples/ecdh.c) exchanges compressed public keys and checks the shared x coordinate against a known answer. Applications pass that output to their authenticated protocol's key derivation function.
- [ECDSA with DER](examples/ecdsa.c) signs a precomputed SHA-512 digest, serializes and parses the signature, and verifies the digest.

The examples use public fixtures and build without OpenSSL. Applications
perform secret operations with private keys and randomized contexts.
The [context documentation](docs/parity.md#context-blinding) covers seeding
and storage.

See [the engineering and verification checklist](docs/parity.md) for
design references, benchmark commands, and P-521 release evidence.
