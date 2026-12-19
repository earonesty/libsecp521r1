# Integrating libsecp521r1 securely

The library implements P-521 point arithmetic, key operations, ECDH and
ECDSA. Authentication, hashing messages, entropy, key derivation and the
rest of the application protocol belong to the caller. Use an established
protocol implementation and its existing cryptographic interfaces.

## Build the example with the installed library

The [secure example](../examples/secure.c) uses OpenSSL 3 for a
cryptographic RNG, hashing, HMAC and clearing application-owned buffers.
It accesses libsecp521r1 solely through its installed public header and
library. The library itself has no OpenSSL dependency. From the source
checkout, on a system with CMake and the OpenSSL 3 development package:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build --config Release --parallel
cmake --install build --config Release --prefix "$PWD/build/install"
cmake -S tests/install -B build-example \
    -DCMAKE_PREFIX_PATH="$PWD/build/install" -DTEST_PKG_CONFIG=OFF
cmake --build build-example --config Release --parallel
ctest --test-dir build-example -C Release -R installed.cmake.secure --output-on-failure
```

For a shared build on Windows, add the installed `bin` directory to
`PATH` before running CTest. The installed consumer CI also exercises the
example through pkg-config where available and as a C++11 consumer. To
run only the existing fixed-vector smoke tests without OpenSSL, configure
the consumer with `-DTEST_SECURE_EXAMPLE=OFF`.

## Entropy and context lifecycle

1. Supply a cryptographically secure random byte function that reports
   failure. The example uses `RAND_priv_bytes_ex`. Abort the operation
   if this or any subsequent step fails.
2. Allocate `secp521r1_context_preallocated_size()` bytes of untyped
   storage. Standard `malloc` provides the required alignment for the
   context. For another allocator, ensure the address meets
   `secp521r1_context_preallocated_alignment()`. Pass the allocation
   and its capacity to `secp521r1_context_preallocated_create`.
3. Generate 32 fresh, unpredictable bytes and pass them to
   `secp521r1_context_randomize`. Erase the seed as soon as it has been
   consumed. Check the return value before using the context.
4. Draw 66 random bytes for each private scalar. Keep only the low bit
   of the first byte, yielding a uniform 521-bit integer. Use
   `secp521r1_ec_seckey_verify` to reject zero and values at or above the
   group order. Draw fresh random bytes on rejection. The example
   aborts after 128 attempts. Reduction modulo the order would bias
   the distribution.
5. Pass the randomized context to secret operations that offer a
   `_with_context` entry point. Check success before using any output.
   At the end of the operation, erase your private scalar, any extracted
   secrets, and each keypair copy using `secp521r1_keypair_clear`.
6. Destroy each live context with `secp521r1_context_preallocated_destroy`
   before releasing its storage. Follow the same cleanup path after
   allocation, RNG or cryptographic errors.

Context state may be reused for secret operations and reseeded with fresh
32-byte randomness under exclusive access. A clone needs its own aligned
allocation and cannot overlap its source. Cloning copies the blinding
state, so reseed a clone independently before relying on independent
blinding. Read-only operations may run concurrently with a shared live
context, including cloning. Reseeding, resetting or destroying a context
requires exclusive access.

A null context, newly created context, or context reset by passing a null
seed to `secp521r1_context_randomize` selects the unrandomized multiplication
path. The context-free calls have the same behavior. This path uses
the library's fixed-pattern arithmetic without the additional scalar
and projective randomization. Randomization preserves the public keys,
ECDH shared coordinates and deterministic signatures. It does not replace
secure key generation. See the [security policy](../SECURITY.md) for the
scope of the available testing and [context blinding](parity.md#context-blinding)
for the underlying computations.

The caller owns input key buffers, seed buffers, derived keys, extracted
secrets, and all copies. Use an erasure routine designed to survive
optimization, such as the example's `OPENSSL_cleanse`, on every path.
Never log or serialize private material as part of an error report.

## ECDSA in a protocol

The signing APIs consume a digest. For example, ES512 is JWS with P-521
and SHA-512. Construct the JWS signing input from the exact encoded header
and payload dictated by the protocol, then compute SHA-512 over those
bytes. Sign the 64-byte digest using
`secp521r1_ecdsa_sign_sha512_with_context` and serialize with
`secp521r1_ecdsa_signature_serialize_compact`. The 132-byte result is the
signature that JWS base64url-encodes. For verification, enforce the
expected algorithm and trusted verification key, require exactly 132
decoded signature bytes, parse them, and verify the protocol digest.

ES512 permits either S representative. A JWS implementation should
explicitly normalize successfully parsed input with
`secp521r1_ecdsa_signature_normalize` before verification if its policy
permits both representatives. If the protocol requires low-S, verify
directly. Normalization changes the signature bytes and is unnecessary
for the library's own signatures. [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html)
and [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4).

For other protocols, use `secp521r1_ecdsa_sign_digest_with_context`
and the matching verifier with the protocol's exact digest bytes.
ECDSA retains up to the first 521 bits of the digest. The default nonce
generation uses deterministic HMAC-SHA-512 separately from the protocol
hash. Prefer the default nonce generator. A custom nonce callback
receives secret material including the canonical key and message
representative, and may receive a substitute key for invalid input.
It must supply fresh unpredictable or securely keyed deterministic
scalar candidates, bind the algorithm and message and honor the
attempt counter. Keep it constant-time with respect to secrets, erase
temporary values, and propagate failures. Callback status and nonce
retries are public. See the [public API contract](../include/secp521r1.h).

## ECDH inside an authenticated protocol

For a concrete integration boundary, consider a certificate-authenticated
TLS 1.3 handshake negotiating secp521r1 and a SHA-384 cipher suite.
The stack generates a fresh ephemeral P-521 scalar per handshake,
creates its public key with the seeded context, and serializes it in
133-byte uncompressed SEC 1 form. The stack enforces the negotiated
group, exact key-share encoding and length, then parses the peer key
and aborts if validation fails. Keep the ECDH and signing keys separate.

Pass the parsed peer point and your ephemeral secret to
`secp521r1_ecdh_raw_with_context`. Retain all 66 bytes of the big-endian
affine x coordinate, including leading zeros. These bytes are the
ECDHE input to TLS's HKDF schedule. The stack supplies the derived salt
from the early secret; HKDF-Extract with the negotiated hash produces
the handshake secret. The example's `tls_handshake_extract` illustrates
this one step for a SHA-384 suite, with the fixed public no-PSK salt
and two locally controlled ephemeral keys.

The TLS stack must continue the specified transcript-bound HKDF
expansions for client and server handshake traffic secrets and later
application traffic secrets. The transcript includes the negotiated
key shares and other handshake messages. The stack validates the
certificate chain and identity, the CertificateVerify signature and
Finished authentication before treating the connection as authenticated.
A successful ECDH computation alone establishes a shared value with
the holder of a public point, without authenticating who holds it.
The example tests the extraction boundary only. See
[RFC 8446 §§4.2.8, 4.4, 7.1 and 7.4.2](https://www.rfc-editor.org/rfc/rfc8446.html).

Use the raw shared coordinate only inside the protocol key schedule.
Erase it once the extraction has completed, and erase the ephemeral
private scalar and derived secrets according to protocol state. The
protocol should discard all provisional state on failure. For a protocol
that integrates derivation as a library callback,
`secp521r1_ecdh_derive_with_context` supplies both padded affine
coordinates. Protect both as secrets even if the KDF needs only x.
The callback must write its complete output buffer, keep protocol
inputs in separate callback data and avoid observable secret-dependent
control flow or addressing. It may see a substitute shared point if
the caller's scalar is invalid, so release derived output only after
the entire ECDH operation succeeds. Erase callback-owned temporary
secrets in both success and failure paths.

See the [compatibility guide](compatibility.md) for encoding, verification
and protocol differences relevant to porting code.
