#ifndef SECP521R1_FIELD_H
#define SECP521R1_FIELD_H

#include "limbs.h"

enum { FE_LIMBS = LIMB_COUNT, FE_BYTES = LIMB_BYTES };

#if defined(SECP521R1_FIELD_WIDE) && !defined(SECP521R1_FIELD_REFERENCE)
enum { FE_WIDE_LIMBS = 9 };
#define FE_WIDE_MASK ((UINT64_C(1) << 58) - 1)
/* Redundant radix-2^58 residue. Each limb is below 2^60. */
typedef struct {
    uint64_t limb[FE_WIDE_LIMBS];
} fe;

#define FE_CONST(a, b, c, d, e, f, g, h, i) \
    {{(a) & FE_WIDE_MASK, \
      (((a) >> 58) | ((b) << 6)) & FE_WIDE_MASK, \
      (((b) >> 52) | ((c) << 12)) & FE_WIDE_MASK, \
      (((c) >> 46) | ((d) << 18)) & FE_WIDE_MASK, \
      (((d) >> 40) | ((e) << 24)) & FE_WIDE_MASK, \
      (((e) >> 34) | ((f) << 30)) & FE_WIDE_MASK, \
      (((f) >> 28) | ((g) << 36)) & FE_WIDE_MASK, \
      (((g) >> 22) | ((h) << 42)) & FE_WIDE_MASK, \
      (((h) >> 16) | ((i) << 48)) & FE_WIDE_MASK}}
#else
/* Canonical residue in little-endian 32-bit limbs with 9 bits in the top limb. */
typedef struct {
    uint32_t limb[FE_LIMBS];
} fe;

#define FE_CONST(a, b, c, d, e, f, g, h, i) \
    {{(uint32_t)(a), (uint32_t)((a) >> 32), \
      (uint32_t)(b), (uint32_t)((b) >> 32), \
      (uint32_t)(c), (uint32_t)((c) >> 32), \
      (uint32_t)(d), (uint32_t)((d) >> 32), \
      (uint32_t)(e), (uint32_t)((e) >> 32), \
      (uint32_t)(f), (uint32_t)((f) >> 32), \
      (uint32_t)(g), (uint32_t)((g) >> 32), \
      (uint32_t)(h), (uint32_t)((h) >> 32), (uint32_t)(i)}}
#endif

void fe_import_words(fe *out, const uint32_t words[FE_LIMBS]);
void fe_export_words(uint32_t words[FE_LIMBS], const fe *in);

/* Decode a public big-endian input. Invalid encodings return 0 and clear out. */
int fe_decode(fe *out, const uint8_t bytes[FE_BYTES]);
/* Decode a possibly secret value already truncated to 521 bits. */
void fe_decode_reduce(fe *out, const uint8_t bytes[FE_BYTES]);
uint32_t fe_is_odd(const fe *in);
void fe_encode(uint8_t bytes[FE_BYTES], const fe *in);

/* Inputs are field residues or freshly imported 521-bit integers.
 * The output may alias either operand. */
void fe_add(fe *out, const fe *a, const fe *b);
/* Inputs must be field residues. The output may alias either operand. */
void fe_sub(fe *out, const fe *a, const fe *b);
/* Multiply a field residue by 2^shift. The shift is public and in [1, 3]. */
void fe_scale_pow2(fe *out, const fe *a, unsigned shift);
void fe_mul(fe *out, const fe *a, const fe *b);
void fe_square(fe *out, const fe *a);
/* Fused operations for the Jacobian formulas. The output may alias an
 * input, and public shifts are in [1, 3]. */
void fe_mul3_sum_diff(fe *out, const fe *a, const fe *b);
void fe_square_sum_sub_sum(fe *out, const fe *a, const fe *b, const fe *c, const fe *d);
void fe_square_sub_scaled(fe *out, const fe *a, const fe *b, unsigned shift);
/* Y' = alpha * (4*beta - x) - 8*gamma^2 for Jacobian doubling. */
void fe_jacobian_double_y(fe *out, const fe *alpha, const fe *beta, const fe *x, const fe *gamma);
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
