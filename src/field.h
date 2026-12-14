#ifndef SECP521R1_FIELD_H
#define SECP521R1_FIELD_H

#include "limbs.h"

enum { FE_LIMBS = LIMB_COUNT, FE_BYTES = LIMB_BYTES };

/* Canonical residue in little-endian 32-bit limbs with 9 bits in the top limb. */
typedef struct {
    uint32_t limb[FE_LIMBS];
} fe;

/* Decode a public big-endian input. Invalid encodings return 0 and clear out. */
int fe_decode(fe *out, const uint8_t bytes[FE_BYTES]);
void fe_encode(uint8_t bytes[FE_BYTES], const fe *in);

/* Inputs must fit in 521 bits. The output may alias either operand. */
void fe_add(fe *out, const fe *a, const fe *b);
/* Inputs must be canonical. The output may alias either operand. */
void fe_sub(fe *out, const fe *a, const fe *b);
/* Multiply a canonical input by 2^shift. The shift is public and in [1, 3]. */
void fe_scale_pow2(fe *out, const fe *a, unsigned shift);
void fe_mul(fe *out, const fe *a, const fe *b);
void fe_square(fe *out, const fe *a);
void fe_negate(fe *out, const fe *a);

/* Inversion maps zero to zero. Square root returns 1 on success, or 0
 * and clears the output if a is a nonsquare. Output may alias the input. */
void fe_inverse(fe *out, const fe *a);
uint32_t fe_sqrt(fe *out, const fe *a);

uint32_t fe_is_zero(const fe *a);
uint32_t fe_equal(const fe *a, const fe *b);
/* Select a for flag 0 and b for flag 1. Both operands are read. */
void fe_select(fe *out, const fe *a, const fe *b, uint32_t flag);

#endif
