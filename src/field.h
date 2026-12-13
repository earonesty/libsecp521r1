#ifndef SECP521R1_FIELD_H
#define SECP521R1_FIELD_H

#include <stdint.h>

enum { FE_LIMBS = 17, FE_BYTES = 66 };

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
void fe_mul(fe *out, const fe *a, const fe *b);

#endif
