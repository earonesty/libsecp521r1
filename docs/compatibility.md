# API and protocol compatibility

Libsecp521r1 follows API conventions from
[libsecp256k1 v0.8.0](https://github.com/bitcoin-core/secp256k1/tree/v0.8.0).
Both libraries have opaque key objects and point/scalar operations for
their respective curves. The following comparison describes the
intentional choices for NIST P-521. Key material and protocol signatures
must use the curve and algorithms specified by the protocol.

| Area | libsecp256k1 v0.8.0 | libsecp521r1 |
| --- | --- | --- |
| Scalars and SEC 1 points | 32-byte scalars; 33-byte compressed and 65-byte uncompressed public points. | 66-byte canonical big-endian scalars; 67-byte compressed and 133-byte uncompressed public points. SEC 1 encodings use the P-521 field width and on-curve validation. |
| ECDH | Default callback hashes the compressed shared point with SHA-256. Custom callbacks receive 32-byte x and y. | `ecdh_raw` returns exactly 66 bytes of affine x, including leading zeros, per SEC 1 ECDH. `ecdh_derive` requires a callback; x and y are each 66 bytes and the caller specifies a nonempty output length. The callback must fill its entire output and returns success or failure. Results are usable only on overall success. |
| ECDSA message input and nonce | 32-byte message representative; deterministic HMAC-SHA-256 nonce function by default. The optional nonce callback accepts message/key, algorithm data and attempt number. | SHA-512 entry points take a 64-byte digest; general digest entry points take any nonempty byte-aligned digest and ECDSA uses its leftmost 521 bits. RFC 6979 HMAC-SHA-512 is always the default PRF. The custom nonce callback receives a 66-byte reduced message representative and key, attempt and caller data, and returns a 66-byte scalar candidate. Attempts are capped at 128. |
| ECDSA wire format | 64-byte compact r \|\| s or DER. DER parsing can represent invalid scalar values in an invalid signature object. | 132-byte compact r \|\| s (66 bytes each), or strict DER up to 139 bytes; parsing requires positive scalars in range. ES512 uses compact encoding per RFC 7518. |
| Low-S and recovery | Signing normalizes to low-S; verification requires low-S. Recovery IDs encode nonce point parity and overflow. | Same verification policy; parsing accepts either S representative. Normalize explicitly for standards such as ES512 that allow high-S. Recovery IDs encode y parity and whether x = r + n; changing the S representative flips the parity bit. Recovered keys require protocol authentication. |
| X-only encoding | 32-byte even-y x-only public keys; BIP 340/341 uses secp256k1. | 66-byte even-y x-only public keys and additive tweaks, with P-521 group arithmetic. Bitcoin wire protocols specify secp256k1. |
| Opaque object layout | Public key, signature and x-only objects are 64 bytes each; keypair 96 bytes; recoverable signature 65 bytes. | Public key, signature and x-only objects are 132 bytes each; keypair 198 bytes. A recoverable signature is the regular signature plus a separate integer recovery ID. Use constructors and accessors, and serialize encodings for storage and exchange. Object bytes are implementation-defined. |

Sources for the curve and encodings are [NIST SP 800-186](https://csrc.nist.gov/pubs/sp/800/186/final)
and [SEC 1 v2](https://www.secg.org/sec1-v2.pdf). ECDSA uses [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final)
and [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html); ES512 uses
[RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4).

## Supported profiles and upstream modules

| Upstream module or feature | P-521 applicability |
| --- | --- |
| Core key operations, ECDSA and ECDH | Standard P-521 arithmetic, keys and ECDSA in NIST and SEC 1 specifications; P-521 ECDH in SEC 1 and SP 800-56A Rev. 3. Protocol profiles include TLS and JOSE. |
| Recovery | SEC 1 §4.1.6 describes ECDSA public-key recovery; the P-521 recovery ID convention is provided by the API. |
| Extrakeys | Even-y points, x-only encodings and tweaks are available as P-521 primitives. Bitcoin uses its own secp256k1-specific protocol encodings. |
| BIP 340 Schnorr and BIP 327 MuSig2 | These profiles specify secp256k1. They would need separately specified P-521 nonce, challenge, transcript and encoding rules. Out of scope. |
| BIP 324 ElligatorSwift | Specifies a map for the secp256k1 field and curve. A separate P-521 construction and wire specification would be needed. Out of scope. |
| BIP 352 Silent Payments | Depends on Bitcoin transactions and Taproot keys over secp256k1. Out of scope. |

The engineering notes contain more detail on
[upstream module applicability](parity.md#applicability-of-upstream-modules).

## Interoperability checks

The regular OpenSSL 3 test suite builds P-521 keys independently and tests
both signing directions over a JWS signing input. The library and OpenSSL
verify DER signatures and convert ES512's fixed-width compact encoding.
The tests exercise low- and high-S representatives, explicit normalization,
wrong digests and keys, and rejected truncated DER/invalid compact scalars.
The same suite checks raw ECDH in both directions with independently derived
OpenSSL keys and a shared x coordinate starting with a zero byte.

See the [interoperability test](../tests/interop.c), existing RFC 6979
vectors and Wycheproof tests. For context initialization and integrating
those primitives into established protocols, see the [integration guide](integration.md).
