#ifndef SECP521R1_SCALAR_H
#define SECP521R1_SCALAR_H

#include "limbs.h"

enum { SCALAR_BYTES = LIMB_BYTES, SCALAR_BLIND_BYTES = 16, SCALAR_BLINDED_BYTES = SCALAR_BYTES + SCALAR_BLIND_BYTES };

/* Canonical Montgomery residue modulo the group order n, with R = 2^544. */
typedef struct {
    uint32_t limb[LIMB_COUNT];
} scalar;

/* Keep the leftmost 521 bits of a 66-byte big-endian input in a
 * separate output buffer. */
static inline void scalar_truncate_521(uint8_t out[SCALAR_BYTES], const uint8_t in[SCALAR_BYTES]) {
    unsigned i;

    out[0] = in[0] >> 7;
    for (i = 1; i < SCALAR_BYTES; ++i) {
        out[i] = (uint8_t)((in[i - 1] << 1) | (in[i] >> 7));
    }
}

/* Decode 66 big-endian bytes. The strict decoder allows zero and returns
 * 1 for inputs less than n. It clears out on failure. The reduction
 * decoder reduces every 528-bit input modulo n. */
uint32_t scalar_decode(scalar *out, const uint8_t bytes[SCALAR_BYTES]);
void scalar_decode_reduce(scalar *out, const uint8_t bytes[SCALAR_BYTES]);
/* Reduce the input and return 1 if the original input was below n. */
uint32_t scalar_decode_reduce_check(scalar *out, const uint8_t bytes[SCALAR_BYTES]);
void scalar_encode(uint8_t bytes[SCALAR_BYTES], const scalar *a);
/* Encode the ordinary representative plus n without reducing the sum. */
void scalar_encode_plus_order(uint8_t bytes[SCALAR_BYTES], const scalar *a);
/* Encode a + blind*n, without reducing, for multiplication of an
 * already validated point in the prime-order group. */
void scalar_encode_blinded(uint8_t bytes[SCALAR_BLINDED_BYTES], const scalar *a,
                           const uint8_t blind[SCALAR_BLIND_BYTES]);

/* The output may alias any input. Inversion maps zero to zero. */
void scalar_add(scalar *out, const scalar *a, const scalar *b);
void scalar_sub(scalar *out, const scalar *a, const scalar *b);
void scalar_mul(scalar *out, const scalar *a, const scalar *b);
void scalar_negate(scalar *out, const scalar *a);
void scalar_inverse(scalar *out, const scalar *a);
/* Variable-time binary GCD, also used as an independent test reference. */
void scalar_inverse_binary_var(scalar *out, const scalar *a);
uint32_t scalar_equal(const scalar *a, const scalar *b);
uint32_t scalar_is_zero(const scalar *a);
uint32_t scalar_is_high(const scalar *a);

/* Choose a for flag 0 or b for flag 1. Both operands are read. */
void scalar_select(scalar *out, const scalar *a, const scalar *b, uint32_t flag);

#endif
