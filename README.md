# libsecp521r1

A standalone C library for the NIST P-521 elliptic curve (secp521r1).
It provides ECDH key agreement, ECDSA signing and verification, and key
operations through a C99 API. The library builds and runs without OpenSSL.

## Install and link

From a checkout, build and install with CMake 3.22 or newer and a C99
compiler. Add `-DBUILD_SHARED_LIBS=ON` for a shared library.
The project is [MIT licensed](LICENSE). See the [release contract](docs/releases.md)
and [changelog](CHANGELOG.md) for versioning and compatibility. The release
contract also explains how to verify signed source releases.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build --parallel
cmake --install build --prefix "$PWD/build/install"
```

Add the installation prefix to `CMAKE_PREFIX_PATH` and link against the
CMake target `secp521r1::secp521r1`. The installation also provides the
`libsecp521r1` pkg-config module.

## Use the API

Start with the [secure integration guide](docs/integration.md) and its
[randomized-context example](examples/secure.c). The
[compatibility guide](docs/compatibility.md) describes P-521 and protocol
encoding conventions and differences from libsecp256k1.

- [Public-key example](examples/pubkey.c) creates a key and serializes it in compressed SEC 1 format. The API also supports uncompressed keys, comparison, sorting, combination, and public and private key tweaks.
- [ECDH example](examples/ecdh.c) exchanges compressed public keys and checks the shared x coordinate against a known answer. Pass the raw output through your authenticated protocol's key derivation function, or supply one as a callback.
- [ECDSA example](examples/ecdsa.c) signs a precomputed SHA-512 digest, round-trips the DER signature, and verifies it. The API supports compact and strict DER encodings, low-S normalization, and public-key recovery. Signing defaults to deterministic HMAC-SHA-512 nonces and accepts a nonce callback.

The API also supports 66-byte x-only public keys with even y. Converting a
full key reports its original parity, and an additive tweak returns a full
key with its parity available. Each keypair holds a private scalar and its
public key. Clear each copy with `secp521r1_keypair_clear` after use.
See the [public header](include/secp521r1.h) for input lengths and failure behavior.

For blinding during secret operations, create a preallocated context, seed it
with 32 fresh bytes from a cryptographic RNG, and use the context-aware
entry points. A preallocated context can be cloned into separate storage
and reseeded independently. Context randomization preserves public keys,
shared secrets, and deterministic signatures. [Context and blinding details](docs/parity.md#context-blinding)

## Benchmarks

Paired P-521 ECDH results against optimized OpenSSL 3.5.10 EVP on a Ryzen 9
8945HS running Linux x86-64. Each run used a wide Release build with assembly
and 20 paired samples of 850 derivations. Latencies are medians in
microseconds per operation. The last column measures the latency change
across paired samples for ECDH with scalar and projective blinding enabled.

| Compiler and core | Raw ECDH | Blinded ECDH | OpenSSL EVP | Blinded vs. EVP |
| --- | ---: | ---: | ---: | ---: |
| GCC 13.3.0, CPU 2 | 177.3 | 223.5 | 229.9 | −2.48% |
| GCC 13.3.0, CPU 4 | 176.4 | 222.7 | 227.8 | −2.17% |
| Clang 18.1.3, CPU 2 | 181.1 | 224.1 | 223.9 | −0.26% |
| Clang 18.1.3, CPU 4 | 176.6 | 223.9 | 226.0 | −0.65% |

Blinded ECDH latency was about 2% lower in the GCC runs and within 1% of
OpenSSL in the Clang runs. [ECDH benchmark details](docs/parity.md#linux-x86-64-assembly)

On the same host with GCC 13.3.0 on CPU 2, the paired ECDSA benchmark used
ten samples of 500 operations. Signing includes DER serialization, and
verification includes DER parsing. Latencies are medians in microseconds
per operation. [ECDSA benchmark methodology](docs/parity.md#paired-openssl-ecdsa-benchmark)

| Operation | libsecp521r1 | libsecp521r1 with blinding | OpenSSL 3.5.10 EVP |
| --- | ---: | ---: | ---: |
| ECDSA sign | 106.6 | 107.1 | 199.1 |
| ECDSA verify | 221.3 | | 374.7 |

Enable `SECP521R1_BENCHMARKS` with `BUILD_TESTING=ON` to build
`bench_ecdh` and `bench_ecdsa`.
[Optimized OpenSSL build instructions](docs/parity.md#openssl-35-lts-comparison)

## Build options and testing

Build and run the tests with OpenSSL 3 development headers.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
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

See the [engineering and verification notes](docs/parity.md) for design
references and the test matrix, and [GitHub Actions](https://github.com/earonesty/libsecp521r1/actions/workflows/ci.yml)
for CI results.
