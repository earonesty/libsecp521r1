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
    SECP521R1_ECDH_BYTES = 66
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
SECP521R1_EXPORT int secp521r1_ec_pubkey_parse(secp521r1_pubkey *out, const uint8_t *input, size_t length);

/* On entry, *length is the buffer capacity. On success it receives the
 * written length. On failure it is set to zero and no output bytes are written. */
SECP521R1_EXPORT int secp521r1_ec_pubkey_serialize(uint8_t *out, size_t *length,
                                                 const secp521r1_pubkey *key, secp521r1_encoding encoding);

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

/* SEC 1 ECDH primitive. The output is the fixed-width affine x coordinate.
 * Pass it to the authenticated protocol's KDF. On failure the output is
 * cleared. Output may alias the secret key buffer. */
SECP521R1_EXPORT int secp521r1_ecdh_raw(uint8_t out[SECP521R1_ECDH_BYTES], const secp521r1_pubkey *peer,
                                      const uint8_t seckey[SECP521R1_SECKEY_BYTES]);

#ifdef __cplusplus
}
#endif
#endif
