#include "field.h"

enum { TOP_BITS = 9, LIMB_BITS = 32, TOP_MASK = (1 << TOP_BITS) - 1 };

static const fe fe_zero = {{0}};

static uint32_t fe_mask(uint32_t flag) {
    /* Reload the expanded mask to keep the compiler from substituting a
     * secret-dependent branch for a mask known to be all ones or zero. */
    volatile uint32_t mask = 0u - flag;
    return mask;
}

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
    keep = ~fe_mask((uint32_t)(((uint64_t)all_ones + 1) >> LIMB_BITS));
    for (i = 0; i < FE_LIMBS; ++i) {
        out->limb[i] &= keep;
    }
}

int fe_decode(fe *out, const uint8_t bytes[FE_BYTES]) {
    fe value = {{0}};
    uint32_t all_ones = UINT32_MAX;
    unsigned i;

    for (i = 0; i < FE_BYTES; ++i) {
        value.limb[i / 4] |= (uint32_t)bytes[FE_BYTES - 1 - i] << (8 * (i % 4));
    }
    for (i = 0; i < FE_LIMBS - 1; ++i) {
        all_ones &= value.limb[i];
    }
    if (value.limb[FE_LIMBS - 1] > TOP_MASK ||
        (value.limb[FE_LIMBS - 1] == TOP_MASK && all_ones == UINT32_MAX)) {
        *out = (fe){{0}};
        return 0;
    }
    *out = value;
    return 1;
}

void fe_encode(uint8_t bytes[FE_BYTES], const fe *in) {
    unsigned i;

    for (i = 0; i < FE_BYTES; ++i) {
        bytes[FE_BYTES - 1 - i] = (uint8_t)(in->limb[i / 4] >> (8 * (i % 4)));
    }
}

void fe_add(fe *out, const fe *a, const fe *b) {
    uint64_t acc = 0;
    unsigned i;

    for (i = 0; i < FE_LIMBS; ++i) {
        acc += (uint64_t)a->limb[i] + b->limb[i];
        out->limb[i] = (uint32_t)acc;
        acc >>= LIMB_BITS;
    }
    fe_reduce(out);
}

void fe_sub(fe *out, const fe *a, const fe *b) {
    uint64_t borrow = 0, carry = 0;
    uint32_t mask;
    unsigned i;

    /* Compute the difference modulo the limb radix, then add p if
     * it was negative. The same radix discards the corrective carry. */
    for (i = 0; i < FE_LIMBS; ++i) {
        uint64_t diff = (uint64_t)a->limb[i] - b->limb[i] - borrow;
        out->limb[i] = (uint32_t)diff;
        borrow = diff >> 63;
    }
    mask = fe_mask((uint32_t)borrow);
    for (i = 0; i < FE_LIMBS - 1; ++i) {
        carry += (uint64_t)out->limb[i] + mask;
        out->limb[i] = (uint32_t)carry;
        carry >>= LIMB_BITS;
    }
    out->limb[FE_LIMBS - 1] += (uint32_t)carry + (mask & TOP_MASK);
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
    uint32_t product[2 * FE_LIMBS] = {0};
    unsigned i, j;

    /* Each step sums one 32x32 product, one stored limb and one carry.
     * Their combined maximum is UINT64_MAX. */
    for (i = 0; i < FE_LIMBS; ++i) {
        uint64_t acc = 0;
        for (j = 0; j < FE_LIMBS; ++j) {
            acc += (uint64_t)a->limb[i] * b->limb[j] + product[i + j];
            product[i + j] = (uint32_t)acc;
            acc >>= LIMB_BITS;
        }
        product[i + FE_LIMBS] = (uint32_t)acc;
    }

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

void fe_negate(fe *out, const fe *a) {
    fe_sub(out, &fe_zero, a);
}

uint32_t fe_equal(const fe *a, const fe *b) {
    uint32_t diff = 0;
    unsigned i;

    for (i = 0; i < FE_LIMBS; ++i) {
        diff |= a->limb[i] ^ b->limb[i];
    }
    return (uint32_t)(((uint64_t)diff - 1u) >> 63);
}

uint32_t fe_is_zero(const fe *a) {
    return fe_equal(a, &fe_zero);
}

void fe_select(fe *out, const fe *a, const fe *b, uint32_t flag) {
    const uint32_t mask = fe_mask(flag);
    unsigned i;

    for (i = 0; i < FE_LIMBS; ++i) {
        out->limb[i] = (a->limb[i] & ~mask) | (b->limb[i] & mask);
    }
}

static void fe_square_n(fe *out, const fe *a, unsigned count) {
    fe value = *a;
    unsigned i;

    for (i = 0; i < count; ++i) {
        fe_square(&value, &value);
    }
    *out = value;
}

void fe_inverse(fe *out, const fe *a) {
    fe x2, x4, x, squared;
    unsigned bits;

    /* xk denotes a^(2^k - 1). Build x512 by doubling that run of
     * ones, append 4 + 2 + 1 ones, then append 01 for p - 2. */
    fe_square(&x2, a);
    fe_mul(&x2, &x2, a);
    fe_square_n(&x4, &x2, 2);
    fe_mul(&x4, &x4, &x2);
    x = x4;
    for (bits = 4; bits < 512; bits *= 2) {
        fe_square_n(&squared, &x, bits);
        fe_mul(&x, &squared, &x);
    }
    fe_square_n(&x, &x, 4);
    fe_mul(&x, &x, &x4);
    fe_square_n(&x, &x, 2);
    fe_mul(&x, &x, &x2);
    fe_square(&x, &x);
    fe_mul(&x, &x, a);
    fe_square_n(&x, &x, 2);
    fe_mul(out, &x, a);
}

uint32_t fe_sqrt(fe *out, const fe *a) {
    fe root, check;
    uint32_t success;

    /* p is 3 mod 4, so a^((p + 1) / 4) is a candidate. */
    fe_square_n(&root, a, 519);
    fe_square(&check, &root);
    success = fe_equal(a, &check);
    fe_select(out, &fe_zero, &root, success);
    return success;
}
