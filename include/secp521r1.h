#ifndef SECP521R1_H
#define SECP521R1_H

#include <stddef.h>
#include <stdint.h>
#include "secp521r1_export.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    SECP521R1_SECKEY_BYTES = 66,
    SECP521R1_COMPRESSED_BYTES = 67,
    SECP521R1_UNCOMPRESSED_BYTES = 133,
    SECP521R1_XONLY_BYTES = 66,
    SECP521R1_ECDH_BYTES = 66,
    SECP521R1_SHA512_BYTES = 64,
    SECP521R1_COMPACT_SIGNATURE_BYTES = 132,
    SECP521R1_DER_SIGNATURE_MAX_BYTES = 139,
    SECP521R1_CONTEXT_SEED_BYTES = 32
};

typedef enum {
    SECP521R1_EC_UNCOMPRESSED = 0,
    SECP521R1_EC_COMPRESSED = 1
} secp521r1_encoding;

/* Copyable opaque value. Initialize with a public-key function below and
 * persist keys using SEC 1 serialization. The representation may change. */
typedef struct {
    uint8_t data[132];
} secp521r1_pubkey;

/* Copyable opaque values. Initialize them with the functions below. A
 * keypair contains secret material. Clear each copy when finished with it. */
typedef struct {
    uint8_t data[2 * SECP521R1_XONLY_BYTES];
} secp521r1_xonly_pubkey;

typedef struct {
    uint8_t data[SECP521R1_SECKEY_BYTES + 2 * SECP521R1_XONLY_BYTES];
} secp521r1_keypair;

/* Copyable opaque ECDSA signature. Serialize it for exchange or storage. */
typedef struct {
    uint8_t data[SECP521R1_COMPACT_SIGNATURE_BYTES];
} secp521r1_ecdsa_signature;

typedef struct secp521r1_context secp521r1_context;

/* Caller-owned context storage. Create takes untyped storage such as a
 * malloc allocation with the reported byte capacity and alignment, and
 * returns null on invalid storage. Destroy clears the
 * context. A null context is accepted by the context-aware operations
 * below and selects the default, unrandomized path. */
SECP521R1_EXPORT size_t secp521r1_context_preallocated_size(void);
SECP521R1_EXPORT size_t secp521r1_context_preallocated_alignment(void);
SECP521R1_EXPORT secp521r1_context *secp521r1_context_preallocated_create(void *memory, size_t length);
/* Copy a live context and its blinding state into separate untyped
 * storage. The destination uses the same size and alignment as create.
 * A null source, invalid storage or overlap returns null without writing
 * to the destination. Keep the source read-only during the copy and
 * destroy each context separately. Randomize copies with independent
 * seeds when they need independent blinding. */
SECP521R1_EXPORT secp521r1_context *secp521r1_context_preallocated_clone(
    const secp521r1_context *source, void *memory, size_t length);
SECP521R1_EXPORT void secp521r1_context_preallocated_destroy(secp521r1_context *context);

/* Seed with 32 unpredictable bytes from the caller's cryptographic RNG
 * before using the context for secret operations. A null seed resets to
 * the unrandomized state. Read-only operations may share a context.
 * Randomization and destruction require exclusive access. */
SECP521R1_EXPORT int secp521r1_context_randomize(secp521r1_context *context,
                                                const uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES]);

/* Functions return 1 on success and 0 on failure. Secret keys and tweaks
 * are fixed-width, big-endian integers. A secret key must be in [1, n-1].
 * A tweak must be in [0, n-1]. A result of zero is a failure. */
SECP521R1_EXPORT int secp521r1_ec_seckey_verify(const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ec_seckey_negate(uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ec_seckey_tweak_add(uint8_t seckey[SECP521R1_SECKEY_BYTES],
                                                 const uint8_t tweak[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ec_seckey_tweak_mul(uint8_t seckey[SECP521R1_SECKEY_BYTES],
                                                 const uint8_t tweak[SECP521R1_SECKEY_BYTES]);

/* Secret-key mutation, public-key creation and parsing clear their
 * writable output when they fail. */
SECP521R1_EXPORT int secp521r1_ec_pubkey_create(secp521r1_pubkey *out,
                                              const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ec_pubkey_create_with_context(const secp521r1_context *context,
                                                           secp521r1_pubkey *out,
                                                           const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ec_pubkey_parse(secp521r1_pubkey *out, const uint8_t *input, size_t length);

/* On entry, *length is the buffer capacity. On success it receives the
 * written length. On failure it is set to zero and no output bytes are written. */
SECP521R1_EXPORT int secp521r1_ec_pubkey_serialize(uint8_t *out, size_t *length,
                                                 const secp521r1_pubkey *key, secp521r1_encoding encoding);

/* Compare full public keys by lexicographic compressed SEC 1 encoding.
 * Invalid and null keys compare equal and sort before valid keys. */
SECP521R1_EXPORT int secp521r1_ec_pubkey_cmp(const secp521r1_pubkey *a, const secp521r1_pubkey *b);

/* Sort an array of pointers to valid public keys in the same order.
 * An empty array is allowed. A null array or an invalid or null member
 * returns 0 without changing the array. The key objects are read-only. */
SECP521R1_EXPORT int secp521r1_ec_pubkey_sort(const secp521r1_pubkey **keys, size_t count);

/* These operations take public points and public tweaks. On failure they
 * clear their writable output. Combine requires at least one input and
 * accepts an output that aliases an input. A sum of infinity is a failure. */
SECP521R1_EXPORT int secp521r1_ec_pubkey_negate(secp521r1_pubkey *key);
SECP521R1_EXPORT int secp521r1_ec_pubkey_tweak_add(secp521r1_pubkey *key,
                                                 const uint8_t tweak[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ec_pubkey_tweak_mul(secp521r1_pubkey *key,
                                                 const uint8_t tweak[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ec_pubkey_combine(secp521r1_pubkey *out,
                                               const secp521r1_pubkey *const *keys, size_t count);

/* An x-only encoding is the 66-byte, big-endian affine x coordinate of
 * the point with even y. Parsing and serialization clear out on failure.
 * Conversion optionally reports the original public key's y parity
 * and clears both outputs on failure. */
SECP521R1_EXPORT int secp521r1_xonly_pubkey_parse(secp521r1_xonly_pubkey *out,
                                                 const uint8_t input[SECP521R1_XONLY_BYTES]);
SECP521R1_EXPORT int secp521r1_xonly_pubkey_serialize(uint8_t out[SECP521R1_XONLY_BYTES],
                                                     const secp521r1_xonly_pubkey *key);
SECP521R1_EXPORT int secp521r1_xonly_pubkey_from_pubkey(secp521r1_xonly_pubkey *out, int *parity,
                                                       const secp521r1_pubkey *key);
/* Compare encodings lexicographically. Invalid and null keys sort before
 * valid keys and compare equal to each other. */
SECP521R1_EXPORT int secp521r1_xonly_pubkey_cmp(const secp521r1_xonly_pubkey *a,
                                               const secp521r1_xonly_pubkey *b);
/* Add tweak*G to the even-y point. A finite result may have odd y.
 * Failure clears the output public key.
 * The check compares the result's x coordinate and exact y parity. */
SECP521R1_EXPORT int secp521r1_xonly_pubkey_tweak_add(secp521r1_pubkey *out,
                                                     const secp521r1_xonly_pubkey *key,
                                                     const uint8_t tweak[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_xonly_pubkey_tweak_add_check(const uint8_t x[SECP521R1_XONLY_BYTES], int parity,
                                                           const secp521r1_xonly_pubkey *key,
                                                           const uint8_t tweak[SECP521R1_SECKEY_BYTES]);

/* Keypair creation and key extraction clear their outputs on failure.
 * Clearing a null keypair is allowed. Extracted secret keys need clearing
 * by their caller. */
SECP521R1_EXPORT int secp521r1_keypair_create(secp521r1_keypair *out,
                                             const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_keypair_create_with_context(const secp521r1_context *context, secp521r1_keypair *out,
                                                          const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_keypair_sec(uint8_t out[SECP521R1_SECKEY_BYTES], const secp521r1_keypair *keypair);
SECP521R1_EXPORT int secp521r1_keypair_pub(secp521r1_pubkey *out, const secp521r1_keypair *keypair);
SECP521R1_EXPORT int secp521r1_keypair_xonly_pub(secp521r1_xonly_pubkey *out, int *parity,
                                                const secp521r1_keypair *keypair);
SECP521R1_EXPORT void secp521r1_keypair_clear(secp521r1_keypair *keypair);
/* Select the secret scalar for the even-y point, add the tweak, and
 * recompute the full public key. The updated pair agrees with the public
 * x-only tweak, including parity. The tweak can be secret. Failure clears
 * the pair. */
SECP521R1_EXPORT int secp521r1_keypair_xonly_tweak_add(secp521r1_keypair *keypair,
                                                     const uint8_t tweak[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_keypair_xonly_tweak_add_with_context(const secp521r1_context *context,
                                                                  secp521r1_keypair *keypair,
                                                                  const uint8_t tweak[SECP521R1_SECKEY_BYTES]);

/* SEC 1 ECDH primitive. The output is the fixed-width affine x coordinate.
 * Pass it to the authenticated protocol's KDF. On failure the output is
 * cleared. Output may alias the secret key buffer. */
SECP521R1_EXPORT int secp521r1_ecdh_raw(uint8_t out[SECP521R1_ECDH_BYTES], const secp521r1_pubkey *peer,
                                      const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdh_raw_with_context(const secp521r1_context *context,
                                                   uint8_t out[SECP521R1_ECDH_BYTES],
                                                   const secp521r1_pubkey *peer,
                                                   const uint8_t seckey[SECP521R1_SECKEY_BYTES]);

/* A protocol-specific derivation receives two 66-byte big-endian secret
 * coordinates. Treat them as secret and use constant-time code. The
 * coordinates are valid only during the call. Write all out_len bytes
 * and return 1 on success, or return 0 on failure. Use data for any
 * protocol inputs. Write derived material only to the supplied buffer.
 * The callback may receive a substitute point for an invalid secret key. */
typedef int (*secp521r1_ecdh_derive_function)(uint8_t *out, size_t out_len,
                                              const uint8_t x[SECP521R1_ECDH_BYTES],
                                              const uint8_t y[SECP521R1_ECDH_BYTES], void *data);

/* Apply derive to the shared point. The callback and nonempty output
 * buffer are required. Pass NULL for data if the callback needs none.
 * Returns 1 only when the exchange and callback both succeed. Failure
 * clears the supplied output. Output may alias the secret key buffer.
 * Keep callback data separate from the output buffer. */
SECP521R1_EXPORT int secp521r1_ecdh_derive(uint8_t *out, size_t out_len, const secp521r1_pubkey *peer,
                                         const uint8_t seckey[SECP521R1_SECKEY_BYTES],
                                         secp521r1_ecdh_derive_function derive, void *data);
SECP521R1_EXPORT int secp521r1_ecdh_derive_with_context(const secp521r1_context *context,
                                                      uint8_t *out, size_t out_len, const secp521r1_pubkey *peer,
                                                      const uint8_t seckey[SECP521R1_SECKEY_BYTES],
                                                      secp521r1_ecdh_derive_function derive, void *data);

/* Compact ECDSA encoding is r || s, each a 66-byte big-endian integer in
 * [1, n-1]. Parsing accepts either S representative. Both functions clear
 * their writable output on failure. */
SECP521R1_EXPORT int secp521r1_ecdsa_signature_parse_compact(secp521r1_ecdsa_signature *out,
                                                           const uint8_t input[SECP521R1_COMPACT_SIGNATURE_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdsa_signature_serialize_compact(uint8_t out[SECP521R1_COMPACT_SIGNATURE_BYTES],
                                                               const secp521r1_ecdsa_signature *signature);

/* Strict DER SEQUENCE of two positive, minimally encoded INTEGERs in
 * [1, n-1]. Parsing accepts either S representative and clears out on
 * failure. Serialization takes capacity in *length, then returns the
 * required size there for a valid signature, even if capacity is too
 * small or out is null. It writes no bytes on failure. */
SECP521R1_EXPORT int secp521r1_ecdsa_signature_parse_der(secp521r1_ecdsa_signature *out,
                                                        const uint8_t *input, size_t length);
SECP521R1_EXPORT int secp521r1_ecdsa_signature_serialize_der(uint8_t *out, size_t *length,
                                                            const secp521r1_ecdsa_signature *signature);

/* Write the low-S form and return 1 if S changed. Return 0 for a signature
 * already in low-S form or an invalid input. The latter clears the output.
 * Pass a null output to check whether normalization is required. */
SECP521R1_EXPORT int secp521r1_ecdsa_signature_normalize(secp521r1_ecdsa_signature *out,
                                                       const secp521r1_ecdsa_signature *signature);

/* Sign a precomputed SHA-512 digest using RFC 6979 deterministic nonces.
 * Signing emits low-S signatures and clears the output on failure.
 * Verification requires low-S. Normalize first to accept a protocol's
 * otherwise valid high-S signatures. */
SECP521R1_EXPORT int secp521r1_ecdsa_sign_sha512(secp521r1_ecdsa_signature *out,
                                               const uint8_t digest[SECP521R1_SHA512_BYTES],
                                               const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdsa_sign_sha512_with_context(const secp521r1_context *context,
                                                            secp521r1_ecdsa_signature *out,
                                                            const uint8_t digest[SECP521R1_SHA512_BYTES],
                                                            const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdsa_verify_sha512(const secp521r1_ecdsa_signature *signature,
                                                 const uint8_t digest[SECP521R1_SHA512_BYTES],
                                                 const secp521r1_pubkey *key);

/* Sign as above and also return a recovery identifier in [0, 3]. Bit 0
 * selects the parity of the nonce point's y coordinate. Bit 1 selects
 * x = r + n instead of x = r. Both outputs are cleared on failure. */
SECP521R1_EXPORT int secp521r1_ecdsa_sign_recoverable_sha512(secp521r1_ecdsa_signature *out, int *recovery_id,
                                                           const uint8_t digest[SECP521R1_SHA512_BYTES],
                                                           const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdsa_sign_recoverable_sha512_with_context(
    const secp521r1_context *context, secp521r1_ecdsa_signature *out, int *recovery_id,
    const uint8_t digest[SECP521R1_SHA512_BYTES], const uint8_t seckey[SECP521R1_SECKEY_BYTES]);

/* Recover the public key selected by an ECDSA signature and its recovery
 * identifier. The identifier is tied to the supplied S representative.
 * Flip its low bit if normalizing high-S. The recovered key still needs
 * authentication by the caller's protocol. Failure clears out. */
SECP521R1_EXPORT int secp521r1_ecdsa_recover_sha512(secp521r1_pubkey *out,
                                                  const secp521r1_ecdsa_signature *signature,
                                                  int recovery_id, const uint8_t digest[SECP521R1_SHA512_BYTES]);

/* Operate on a nonempty, byte-aligned digest of an already hashed message.
 * ECDSA uses the leftmost 521 bits, or the entire digest if shorter.
 * These signing functions always use HMAC-SHA-512 for deterministic
 * nonce generation, the variant in RFC 6979 section 3.6. Choose the
 * message hash according to the caller's protocol. Low-S, recovery
 * identifiers, and failure outputs follow the SHA-512 API above. */
SECP521R1_EXPORT int secp521r1_ecdsa_sign_digest(secp521r1_ecdsa_signature *out,
                                               const uint8_t *digest, size_t digest_len,
                                               const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdsa_sign_digest_with_context(const secp521r1_context *context,
                                                            secp521r1_ecdsa_signature *out,
                                                            const uint8_t *digest, size_t digest_len,
                                                            const uint8_t seckey[SECP521R1_SECKEY_BYTES]);

/* Write a fresh, secret nonce as a 66-byte big-endian scalar in [1,n-1].
 * Return 1 to supply a candidate, or 0 to abort. An out-of-range nonce
 * or a zero signature component causes a retry with the next attempt
 * number. Attempts start at zero and are limited to 128 per signature.
 *
 * message is the big-endian ECDSA message representative reduced modulo
 * n. key is the canonical secret key, or scalar one when the input key
 * is invalid. The pointers are valid only for the duration of the call.
 * Use a cryptographically secure random nonce or a keyed derivation
 * that binds the message, algorithm and attempt. Keep nonce and key
 * material secret. The callback's return value and retry count are public. */
typedef int (*secp521r1_ecdsa_nonce_fn)(
    uint8_t nonce[SECP521R1_SECKEY_BYTES], const uint8_t message[SECP521R1_SECKEY_BYTES],
    const uint8_t key[SECP521R1_SECKEY_BYTES], unsigned int attempt, void *data);

/* Sign with a caller-supplied nonce function. A null nonce function uses
 * the default deterministic signer and ignores data. context and
 * recovery_id may be null. On failure, clear both outputs, if supplied. */
SECP521R1_EXPORT int secp521r1_ecdsa_sign_digest_with_nonce(
    const secp521r1_context *context, secp521r1_ecdsa_signature *out, int *recovery_id,
    const uint8_t *digest, size_t digest_len, const uint8_t seckey[SECP521R1_SECKEY_BYTES],
    secp521r1_ecdsa_nonce_fn nonce_fn, void *data);

SECP521R1_EXPORT int secp521r1_ecdsa_verify_digest(const secp521r1_ecdsa_signature *signature,
                                                 const uint8_t *digest, size_t digest_len,
                                                 const secp521r1_pubkey *key);
SECP521R1_EXPORT int secp521r1_ecdsa_sign_recoverable_digest(secp521r1_ecdsa_signature *out, int *recovery_id,
                                                           const uint8_t *digest, size_t digest_len,
                                                           const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdsa_sign_recoverable_digest_with_context(
    const secp521r1_context *context, secp521r1_ecdsa_signature *out, int *recovery_id,
    const uint8_t *digest, size_t digest_len, const uint8_t seckey[SECP521R1_SECKEY_BYTES]);
SECP521R1_EXPORT int secp521r1_ecdsa_recover_digest(secp521r1_pubkey *out,
                                                  const secp521r1_ecdsa_signature *signature,
                                                  int recovery_id, const uint8_t *digest, size_t digest_len);

#ifdef __cplusplus
}
#endif
#endif
