#include "field.h"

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
}

uint32_t fe_is_odd(const fe *in) {
    fe canonical;

    contract(&canonical, in);
    return (uint32_t)canonical.limb[0] & 1u;
}

uint32_t fe_is_zero(const fe *a) {
    fe canonical;
    uint64_t any = 0;
    unsigned i;

    contract(&canonical, a);
    for (i = 0; i < WIDE_LIMBS; ++i) {
        any |= canonical.limb[i];
    }
    return (uint32_t)(any == 0);
}

uint32_t fe_equal(const fe *a, const fe *b) {
    fe delta;

    fe_sub(&delta, a, b);
    return fe_is_zero(&delta);
}

void fe_select(fe *out, const fe *a, const fe *b, uint32_t flag) {
    const uint64_t mask = (uint64_t)0 - flag;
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

static void subtract_words(fe *out, const fe *a, unsigned shift, const fe *b) {
    uint64_t differences[WIDE_LIMBS];
    unsigned i;

    /* Add 16p limbwise before subtracting. Each added digit is
     * larger than a limb of b, including at the top. */
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        differences[i] = (a->limb[i] << shift) + 16 * mask_limb - b->limb[i];
    }
    differences[WIDE_LIMBS - 1] = (a->limb[WIDE_LIMBS - 1] << shift) + 16 * mask_top - b->limb[WIDE_LIMBS - 1];
    partial_carry(out, differences);
}

void fe_sub(fe *out, const fe *a, const fe *b) {
    subtract_words(out, a, 0, b);
}

void fe_scaled_sub(fe *out, const fe *a, unsigned shift, const fe *b) {
    subtract_words(out, a, shift, b);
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
    /* Plain products fit in 125 bits and fused products in 127.
     * Split the columns into three radix-2^58 digits. The first
     * limb receives at most three low or middle digits and twice
     * a high digit (< 2^11), so all outputs stay below 2^60. */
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

void fe_mul_small(fe *out, const fe *a, const fe *b, unsigned factor) {
    uint128 columns[WIDE_LIMBS];
    uint64_t scaled[WIDE_LIMBS];
    unsigned i;

    /* Multiplying one operand by at most three keeps all columns below 2^127. */
    for (i = 0; i < WIDE_LIMBS; ++i) {
        scaled[i] = b->limb[i] * factor;
    }
    wide_mul_columns(columns, a->limb, scaled);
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

void fe_mul_sub_scaled(fe *out, const fe *a, const fe *b, const fe *c, unsigned shift) {
    uint128 columns[WIDE_LIMBS];

    wide_mul_columns(columns, a->limb, b->limb);
    subtract_scaled(columns, c, shift);
    reduce_wide(out, columns);
}
