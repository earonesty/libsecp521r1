#ifndef SECP521R1_SHA512_H
#define SECP521R1_SHA512_H

#include <stddef.h>
#include <stdint.h>

enum { SHA512_BYTES = 64, SHA512_BLOCK_BYTES = 128 };

typedef struct {
    uint64_t state[8], byte_count_low, byte_count_high;
    uint8_t block[SHA512_BLOCK_BYTES];
} sha512;

typedef struct {
    sha512 inner, outer;
} hmac_sha512;

/* Lengths are public. Finalization clears the context. */
void sha512_init(sha512 *ctx);
void sha512_update(sha512 *ctx, const uint8_t *data, size_t length);
void sha512_final(sha512 *ctx, uint8_t out[SHA512_BYTES]);
void hmac_sha512_init(hmac_sha512 *ctx, const uint8_t *key, size_t length);
void hmac_sha512_update(hmac_sha512 *ctx, const uint8_t *data, size_t length);
void hmac_sha512_final(hmac_sha512 *ctx, uint8_t out[SHA512_BYTES]);

#endif
