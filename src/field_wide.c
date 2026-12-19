#include "field.h"
#include "clear.h"

__extension__ typedef unsigned __int128 uint128;

/* Keep the generated columns and their reduction in the same instruction
 * stream so the compiler can schedule products and carries together. */
#if defined(__GNUC__) || defined(__clang__)
#define WIDE_INLINE static inline __attribute__((__always_inline__))
#else
#define WIDE_INLINE static inline
#endif

enum { WIDE_LIMBS = FE_WIDE_LIMBS, WIDE_BITS = 58, WIDE_TOP_BITS = 57,
       PACK_SHIFT = 64 - WIDE_BITS };
static const uint64_t mask_limb = FE_WIDE_MASK;
static const uint64_t mask_top = (UINT64_C(1) << WIDE_TOP_BITS) - 1;

void fe_import_words(fe *out, const uint32_t in[FE_LIMBS]) {
    uint64_t packed[WIDE_LIMBS];
    unsigned i;

    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        packed[i] = in[2 * i] | ((uint64_t)in[2 * i + 1] << LIMB_BITS);
    }
    packed[WIDE_LIMBS - 1] = in[FE_LIMBS - 1];
    out->limb[0] = packed[0] & mask_limb;
    for (i = 1; i < WIDE_LIMBS; ++i) {
        const unsigned shift = i * PACK_SHIFT;
        out->limb[i] = ((packed[i - 1] >> (64 - shift)) | (packed[i] << shift)) & mask_limb;
    }
    secure_clear(packed, sizeof(packed));
}

static uint64_t normalize_wide(uint64_t value[WIDE_LIMBS]) {
    uint64_t carry = 0;
    unsigned i;

    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        carry += value[i];
        value[i] = carry & mask_limb;
        carry >>= WIDE_BITS;
    }
    carry += value[WIDE_LIMBS - 1];
    value[WIDE_LIMBS - 1] = carry & mask_top;
    return carry >> WIDE_TOP_BITS;
}

static void contract(fe *out, const fe *in) {
    uint64_t all = mask_limb, carry;
    uint64_t keep;
    unsigned i;

    *out = *in;
    /* Limbs are below 2^60. The first carry is at most eight. If
     * adding it spills again, the remainder is below eight. */
    carry = normalize_wide(out->limb);
    out->limb[0] += carry;
    carry = normalize_wide(out->limb);
    out->limb[0] += carry;
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        all &= out->limb[i];
    }
    all &= out->limb[WIDE_LIMBS - 1] | (mask_limb ^ mask_top);
    /* Reload the guard because Clang can branch on a simple mask. */
    keep = UINT64_C(0x100000001) * limbs_mask((uint32_t)(all != mask_limb));
    for (i = 0; i < WIDE_LIMBS; ++i) {
        out->limb[i] &= keep;
    }
}

void fe_export_words(uint32_t words[FE_LIMBS], const fe *in) {
    fe canonical;
    unsigned i;

    contract(&canonical, in);
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        const unsigned shift = i * PACK_SHIFT;
        const uint64_t word = (canonical.limb[i] >> shift) | (canonical.limb[i + 1] << (WIDE_BITS - shift));

        words[2 * i] = (uint32_t)word;
        words[2 * i + 1] = (uint32_t)(word >> LIMB_BITS);
    }
    words[FE_LIMBS - 1] = (uint32_t)(canonical.limb[WIDE_LIMBS - 1] >> ((WIDE_LIMBS - 1) * PACK_SHIFT));
    secure_clear(&canonical, sizeof(canonical));
}

uint32_t fe_is_odd(const fe *in) {
    fe canonical;
    uint32_t odd;

    contract(&canonical, in);
    odd = (uint32_t)canonical.limb[0] & 1u;
    secure_clear(&canonical, sizeof(canonical));
    return odd;
}

uint32_t fe_is_zero(const fe *a) {
    const uint64_t multiple = (UINT64_C(0) - a->limb[0]) & mask_limb;
    uint64_t carry = multiple, low = 0;
    unsigned i;

    /* If a represents k*p, the limb bounds give k < 2^58 and the
     * bottom digit is -k modulo 2^58. Check a+k=k*2^521 directly. */
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        carry += a->limb[i];
        low |= carry & mask_limb;
        carry >>= WIDE_BITS;
    }
    carry += a->limb[WIDE_LIMBS - 1];
    low |= (carry & mask_top) | ((carry >> WIDE_TOP_BITS) ^ multiple);
    return (uint32_t)(low == 0);
}

uint32_t fe_equal(const fe *a, const fe *b) {
    fe delta;

    fe_sub(&delta, a, b);
    return fe_is_zero(&delta);
}

void fe_select(fe *out, const fe *a, const fe *b, uint32_t flag) {
    /* Reload the expanded mask to keep inlining and LTO from turning
     * the selection into a secret-dependent source address. */
    const uint64_t mask = UINT64_C(0x100000001) * limbs_mask(flag);
    unsigned i;

    for (i = 0; i < WIDE_LIMBS; ++i) {
        out->limb[i] = (a->limb[i] & ~mask) | (b->limb[i] & mask);
    }
}

static void partial_carry(fe *out, const uint64_t in[WIDE_LIMBS]) {
    unsigned i;

    /* Carry each digit once in parallel. A carry past bit 522
     * doubles when it wraps modulo 2^521-1. Even eight times a limb
     * plus the subtraction bias fits in 64 bits, so these carries
     * leave every output below 2^60. */
    out->limb[0] = (in[0] & mask_limb) + 2 * (in[WIDE_LIMBS - 1] >> WIDE_BITS);
    for (i = 1; i < WIDE_LIMBS; ++i) {
        out->limb[i] = (in[i] & mask_limb) + (in[i - 1] >> WIDE_BITS);
    }
}

void fe_add(fe *out, const fe *a, const fe *b) {
    uint64_t sums[WIDE_LIMBS];
    unsigned i;

    for (i = 0; i < WIDE_LIMBS; ++i) {
        sums[i] = a->limb[i] + b->limb[i];
    }
    partial_carry(out, sums);
}

void fe_sub(fe *out, const fe *a, const fe *b) {
    uint64_t differences[WIDE_LIMBS];
    unsigned i;

    /* Add 16p limbwise before subtracting. Each added digit is
     * larger than a limb of b, including at the top. */
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        differences[i] = a->limb[i] + 16 * mask_limb - b->limb[i];
    }
    differences[WIDE_LIMBS - 1] = a->limb[WIDE_LIMBS - 1] + 16 * mask_top - b->limb[WIDE_LIMBS - 1];
    partial_carry(out, differences);
}

void fe_scale_pow2(fe *out, const fe *a, unsigned shift) {
    uint64_t scaled[WIDE_LIMBS];
    unsigned i;

    for (i = 0; i < WIDE_LIMBS; ++i) {
        scaled[i] = a->limb[i] << shift;
    }
    partial_carry(out, scaled);
}

WIDE_INLINE void reduce_wide(fe *out, const uint128 columns[WIDE_LIMBS]) {
    uint64_t *value = out->limb;
    unsigned i;
    /* Split the columns into three radix-2^58 digits. The first
     * limb receives at most three low or middle digits and twice
     * a high digit (< 2^12), so all outputs stay below 2^60. */
    value[0] = ((uint64_t)columns[0] & mask_limb) +
        2 * (((uint64_t)(columns[8] >> WIDE_BITS) & mask_limb) + (uint64_t)(columns[7] >> (2 * WIDE_BITS)));
    value[1] = ((uint64_t)columns[1] & mask_limb) +
        ((uint64_t)(columns[0] >> WIDE_BITS) & mask_limb) + 2 * (uint64_t)(columns[8] >> (2 * WIDE_BITS));
    for (i = 2; i < WIDE_LIMBS; ++i) {
        value[i] = ((uint64_t)columns[i] & mask_limb) +
            ((uint64_t)(columns[i - 1] >> WIDE_BITS) & mask_limb) +
            (uint64_t)(columns[i - 2] >> (2 * WIDE_BITS));
    }
}

#include "field_wide_columns.inc"

WIDE_INLINE void wide_mul_columns(uint128 out[WIDE_LIMBS], const uint64_t x[WIDE_LIMBS],
                                 const uint64_t y[WIDE_LIMBS]) {
    uint64_t x_sum[5], y_sum[5];
    uint128 low[WIDE_LIMBS], high[WIDE_LIMBS], cross[WIDE_LIMBS];
    unsigned i;

    /* Split each input after four digits and recover the cross terms
     * from the product of sums. With B = 2^58, all inputs have digits
     * below 24B and each pairwise product is below 216B^2 (see the
     * fused callers). A sum-product column has weight at most 16
     * because digit 4 of each sum has no low-half contribution. Both
     * the doubled digits and the widened columns fit their types. */
    for (i = 0; i < 4; ++i) {
        x_sum[i] = x[i] + x[i + 4];
        y_sum[i] = y[i] + y[i + 4];
    }
    x_sum[4] = x[8];
    y_sum[4] = y[8];
    wide_mul4_columns(low, x, y);
    wide_mul5_columns(high, x + 4, y + 4);
    wide_mul5_columns(cross, x_sum, y_sum);
    for (i = 0; i < WIDE_LIMBS; ++i) {
        cross[i] -= low[i] + high[i];
    }

    /* Assemble low + B^4 * cross + B^8 * high using B^9 = 2 mod p.
     * The resulting columns retain the direct product's weight bound. */
    for (i = 0; i < 4; ++i) {
        out[i] = low[i] + 2 * (cross[i + 5] + high[i + 1]);
    }
    for (i = 4; i < 8; ++i) {
        out[i] = low[i] + cross[i - 4] + 2 * high[i + 1];
    }
    out[8] = cross[4] + high[0];
}

void fe_mul(fe *out, const fe *a, const fe *b) {
    uint128 columns[WIDE_LIMBS];

    wide_mul_columns(columns, a->limb, b->limb);
    reduce_wide(out, columns);
}

void fe_square(fe *out, const fe *a) {
    uint128 columns[WIDE_LIMBS];

    wide_square_columns(columns, a->limb);
    reduce_wide(out, columns);
}

void fe_mul3_sum_diff(fe *out, const fe *a, const fe *b) {
    uint128 columns[WIDE_LIMBS];
    uint64_t sum[WIDE_LIMBS], difference[WIDE_LIMBS];
    unsigned i;

    /* With B=2^58, the bias is 5(B^9-2)=10p. The digit bounds
     * are 24B for 3(a+b) and 9B for the biased difference.
     * Nine products of weight at most two fit in 128 bits. */
    sum[0] = 3 * (a->limb[0] + b->limb[0]);
    difference[0] = a->limb[0] + 5 * (mask_limb - 1) - b->limb[0];
    for (i = 1; i < WIDE_LIMBS; ++i) {
        sum[i] = 3 * (a->limb[i] + b->limb[i]);
        difference[i] = a->limb[i] + 5 * mask_limb - b->limb[i];
    }
    wide_mul_columns(columns, difference, sum);
    reduce_wide(out, columns);
}

static void subtract_scaled(uint128 columns[WIDE_LIMBS], const fe *a, unsigned shift) {
    unsigned i;

    /* Add 128p as a positive digit bias. Even the narrow top digit
     * covers the largest shifted limb, so the subtraction is unsigned. */
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        columns[i] += ((uint128)mask_limb << 7) - (a->limb[i] << shift);
    }
    columns[WIDE_LIMBS - 1] += ((uint128)mask_top << 7) - (a->limb[WIDE_LIMBS - 1] << shift);
}

void fe_square_sub_scaled(fe *out, const fe *a, const fe *b, unsigned shift) {
    uint128 columns[WIDE_LIMBS];

    wide_square_columns(columns, a->limb);
    subtract_scaled(columns, b, shift);
    reduce_wide(out, columns);
}

void fe_square_sum_sub_sum(fe *out, const fe *a, const fe *b, const fe *c, const fe *d) {
    uint128 columns[WIDE_LIMBS];
    uint64_t sum[WIDE_LIMBS];
    unsigned i;

    /* Sum digits are below 2^61. The square columns fit in 127
     * bits and the 128p bias covers each digit of c+d. */
    for (i = 0; i < WIDE_LIMBS; ++i) {
        sum[i] = a->limb[i] + b->limb[i];
    }
    wide_square_columns(columns, sum);
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        columns[i] += ((uint128)mask_limb << 7) - (c->limb[i] + d->limb[i]);
    }
    columns[WIDE_LIMBS - 1] += ((uint128)mask_top << 7) -
        (c->limb[WIDE_LIMBS - 1] + d->limb[WIDE_LIMBS - 1]);
    reduce_wide(out, columns);
}

void fe_jacobian_double_y(fe *out, const fe *alpha, const fe *beta, const fe *x, const fe *gamma) {
    uint64_t difference[WIDE_LIMBS];
    uint128 product[WIDE_LIMBS], square[WIDE_LIMBS];
    const uint128 unit = (uint128)9 << 66;
    const uint128 bias = unit * mask_limb;
    unsigned i;

    /* Add 5*(B^9-2) = 10p before subtracting x. With B=2^58,
     * each digit of the difference is nonnegative and below 21B.
     * Even double a difference digit fits in a uint64_t. */
    difference[0] = (beta->limb[0] << 2) + 5 * (mask_limb - 1) - x->limb[0];
    for (i = 1; i < WIDE_LIMBS; ++i) {
        difference[i] = (beta->limb[i] << 2) + 5 * mask_limb - x->limb[i];
    }

    /* A folded column has weight at most 17. The product stays
     * below 1428*B^2 and the scaled square below 2176*B^2.
     * The digits of unit*(B^9-2) are at least 2304*B^2 - 2*unit,
     * so the scaled square fits under the bias in each column.
     * Adding the product column stays below 4096*B^2 = 2^128. */
    wide_mul_columns(product, alpha->limb, difference);
    wide_square_columns(square, gamma->limb);
    product[0] += (bias - unit) - (square[0] << 3);
    for (i = 1; i < WIDE_LIMBS; ++i) {
        product[i] += bias - (square[i] << 3);
    }
    reduce_wide(out, product);
}
