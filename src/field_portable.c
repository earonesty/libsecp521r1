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

static void fe_reduce_product(fe *out, const uint32_t product[2 * FE_LIMBS]) {
    fe high;
    unsigned i;

    /* Split at bit 521. Each half fits in 521 bits, so the sum fits in
     * the same reducer used for addition. */
    for (i = 0; i < FE_LIMBS; ++i) {
        out->limb[i] = product[i];
        high.limb[i] = (product[FE_LIMBS - 1 + i] >> TOP_BITS) |
                       (product[FE_LIMBS + i] << (LIMB_BITS - TOP_BITS));
    }
    out->limb[FE_LIMBS - 1] &= TOP_MASK;
    fe_add(out, out, &high);
}

void fe_mul(fe *out, const fe *a, const fe *b) {
    uint32_t product[2 * FE_LIMBS];

    limbs_mul(product, a->limb, b->limb);
    fe_reduce_product(out, product);
}

void fe_square(fe *out, const fe *a) {
    uint32_t product[2 * FE_LIMBS] = {0};
    uint64_t carry = 0;
    unsigned i, j;

    /* Accumulate one triangle. Each off-diagonal term occurs twice
     * in the square, and every diagonal term occurs once. */
    for (i = 0; i < FE_LIMBS; ++i) {
        uint64_t acc = 0;
        for (j = i + 1; j < FE_LIMBS; ++j) {
            acc += (uint64_t)a->limb[i] * a->limb[j] + product[i + j];
            product[i + j] = (uint32_t)acc;
            acc >>= LIMB_BITS;
        }
        product[i + FE_LIMBS] = (uint32_t)acc;
    }
    /* Double each off-diagonal column and add the corresponding half
     * of the diagonal square during the same carry pass. */
    for (i = 0; i < FE_LIMBS; ++i) {
        const uint64_t square = (uint64_t)a->limb[i] * a->limb[i];
        carry += ((uint64_t)product[2 * i] << 1) + (uint32_t)square;
        product[2 * i] = (uint32_t)carry;
        carry >>= LIMB_BITS;
        carry += ((uint64_t)product[2 * i + 1] << 1) + (square >> LIMB_BITS);
        product[2 * i + 1] = (uint32_t)carry;
        carry >>= LIMB_BITS;
    }

    fe_reduce_product(out, product);
}
