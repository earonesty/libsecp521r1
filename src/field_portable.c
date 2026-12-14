#include "field.h"

enum { TOP_BITS = 9, TOP_MASK = (1 << TOP_BITS) - 1 };

/* The input fits in 522 bits and is at most 2p. Fold bit 521 into bit 0
 * using 2^521 == 1 mod p. The result is at most p. */
static void fe_reduce(fe *out) {
    uint64_t acc = out->limb[FE_LIMBS - 1] >> TOP_BITS;
    uint32_t all_ones = UINT32_MAX;
    uint32_t keep;
    unsigned i;

    out->limb[FE_LIMBS - 1] &= TOP_MASK;
    for (i = 0; i < FE_LIMBS; ++i) {
        acc += out->limb[i];
        out->limb[i] = (uint32_t)acc;
        acc >>= LIMB_BITS;
    }

    /* p is the only noncanonical result. Treat the unused top bits as
     * ones so the same bit test covers every limb. */
    for (i = 0; i < FE_LIMBS - 1; ++i) {
        all_ones &= out->limb[i];
    }
    all_ones &= out->limb[FE_LIMBS - 1] | ~(uint32_t)TOP_MASK;
    keep = ~limbs_mask((uint32_t)(((uint64_t)all_ones + 1) >> LIMB_BITS));
    for (i = 0; i < FE_LIMBS; ++i) {
        out->limb[i] &= keep;
    }
}

void fe_add(fe *out, const fe *a, const fe *b) {
    limbs_add(out->limb, a->limb, b->limb, UINT32_MAX);
    fe_reduce(out);
}

enum { PACKED_HALF_LIMBS = 9, PACKED_LIMBS = 2 * PACKED_HALF_LIMBS, PACKED_BITS = 29 };
static const uint32_t packed_mask = (UINT32_C(1) << PACKED_BITS) - 1;

/* Pack only for products. The public field representation and other
 * field operations continue to use canonical radix-2^32 words. */
static void pack(uint32_t out[PACKED_LIMBS], const fe *in) {
    unsigned i;

    for (i = 0; i < PACKED_LIMBS; ++i) {
        const unsigned bit = i * PACKED_BITS;
        const unsigned index = bit / LIMB_BITS;
        const uint64_t pair = in->limb[index] | ((uint64_t)in->limb[index + 1] << LIMB_BITS);
        out[i] = (uint32_t)(pair >> (bit % LIMB_BITS)) & packed_mask;
    }
}

static void unpack(fe *out, const uint64_t columns[PACKED_LIMBS]) {
    uint64_t digits[PACKED_LIMBS + 2] = {0};
    uint64_t carry = 0;
    unsigned i;

    /* A folded column has at most 35 products of two 29-bit digits,
     * counting weights. The column and incoming carry fit in 64 bits.
     * Fold at bit 521, then carry again before unpacking. */
    for (i = 0; i < PACKED_LIMBS - 1; ++i) {
        carry += columns[i];
        digits[i] = carry & packed_mask;
        carry >>= PACKED_BITS;
    }
    carry += columns[PACKED_LIMBS - 1];
    digits[PACKED_LIMBS - 1] = carry & (packed_mask >> 1);
    carry >>= PACKED_BITS - 1;
    for (i = 0; i < PACKED_LIMBS - 1; ++i) {
        carry += digits[i];
        digits[i] = carry & packed_mask;
        carry >>= PACKED_BITS;
    }
    digits[PACKED_LIMBS - 1] += carry;
    for (i = 0; i < FE_LIMBS; ++i) {
        const unsigned bit = i * LIMB_BITS;
        const unsigned index = bit / PACKED_BITS;
        /* At offset 27 or 28 a 32-bit word spans three digits. */
        const uint64_t bits = digits[index] | (digits[index + 1] << PACKED_BITS)
            | (digits[index + 2] << (2 * PACKED_BITS));
        out->limb[i] = (uint32_t)(bits >> (bit % PACKED_BITS));
    }
    /* The final top digit can have one extra bit after the carry. */
    fe_reduce(out);
}

#include "field_portable_columns.inc"

static void combine(uint64_t out[PACKED_LIMBS], const uint64_t lower[PACKED_LIMBS],
                    const uint64_t upper[PACKED_LIMBS], const uint64_t sums[PACKED_LIMBS]) {
    unsigned i;

    /* The middle coefficients are the product of sums minus the two
     * half-products. The subtraction cannot underflow. The upper
     * product and the high half of the middle product wrap with weight
     * two because 18*29 = 522. */
    for (i = 0; i < PACKED_HALF_LIMBS; ++i) {
        const unsigned j = i + PACKED_HALF_LIMBS;
        const uint64_t middle_low = sums[i] - lower[i] - upper[i];
        const uint64_t middle_high = sums[j] - lower[j] - upper[j];

        out[i] = lower[i] + 2 * (upper[i] + middle_high);
        out[j] = lower[j] + 2 * upper[j] + middle_low;
    }
}

void fe_mul(fe *out, const fe *a, const fe *b) {
    uint32_t x[PACKED_LIMBS], y[PACKED_LIMBS];
    uint32_t x_sum[PACKED_HALF_LIMBS], y_sum[PACKED_HALF_LIMBS];
    uint64_t columns[PACKED_LIMBS], lower[PACKED_LIMBS], upper[PACKED_LIMBS], sums[PACKED_LIMBS];
    unsigned i;

    pack(x, a);
    pack(y, b);
    for (i = 0; i < PACKED_HALF_LIMBS; ++i) {
        x_sum[i] = x[i] + x[i + PACKED_HALF_LIMBS];
        y_sum[i] = y[i] + y[i + PACKED_HALF_LIMBS];
    }
    portable_mul_columns(lower, x, y);
    portable_mul_columns(upper, x + PACKED_HALF_LIMBS, y + PACKED_HALF_LIMBS);
    portable_mul_columns(sums, x_sum, y_sum);
    combine(columns, lower, upper, sums);
    unpack(out, columns);
}

void fe_square(fe *out, const fe *a) {
    uint32_t x[PACKED_LIMBS], sum[PACKED_HALF_LIMBS];
    uint64_t columns[PACKED_LIMBS], lower[PACKED_LIMBS], upper[PACKED_LIMBS], sums[PACKED_LIMBS];
    unsigned i;

    pack(x, a);
    for (i = 0; i < PACKED_HALF_LIMBS; ++i) {
        sum[i] = x[i] + x[i + PACKED_HALF_LIMBS];
    }
    portable_square_columns(lower, x);
    portable_square_columns(upper, x + PACKED_HALF_LIMBS);
    portable_square_columns(sums, sum);
    combine(columns, lower, upper, sums);
    unpack(out, columns);
}
