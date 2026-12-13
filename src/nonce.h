#ifndef SECP521R1_NONCE_H
#define SECP521R1_NONCE_H

#include "scalar.h"
#include "sha512.h"

typedef struct {
    uint8_t key[SHA512_BYTES], value[SHA512_BYTES];
    int retry;
} rfc6979_nonce;

/* P-521 RFC 6979 nonce stream for a SHA-512 digest and a canonical key.
 * A subsequent call to generate acts as rejection of the prior output.
 * Each candidate is a 521-bit integer. The caller validates it against n. */
void rfc6979_nonce_init(rfc6979_nonce *nonce, const uint8_t seckey[SCALAR_BYTES],
                        const uint8_t digest[SHA512_BYTES]);
void rfc6979_nonce_generate(rfc6979_nonce *nonce, uint8_t out[SCALAR_BYTES]);
void rfc6979_nonce_clear(rfc6979_nonce *nonce);

#endif
