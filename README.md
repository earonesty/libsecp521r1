# libsecp521r1

A standalone C library under development for the NIST P-521 elliptic curve
(secp521r1). The project uses Bitcoin Core's libsecp256k1 as its engineering
reference for APIs, implementation review, security testing, build support, and
documentation.

The current implementation is the internal portable field arithmetic for
addition, multiplication, and canonical encoding. Its test suite checks boundary
cases and deterministic random inputs against OpenSSL's BIGNUM implementation.
The public cryptographic API and release verification are pending.

Build and run the tests with CMake 3.22 or newer, a C99 compiler, and OpenSSL 3
development headers. OpenSSL is used by the test executable.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

See [the parity checklist](docs/parity.md) for the upstream pin, reference
commands, and evidence required for a release.
