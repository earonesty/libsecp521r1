#ifndef SECP521R1_LIMBS_H
#define SECP521R1_LIMBS_H

#include <stdint.h>

enum { LIMB_BITS = 32, LIMB_COUNT = 17, LIMB_BYTES = 66 };

static inline uint32_t limbs_mask(uint32_t flag) {
    /* Reload the expanded mask to keep the compiler from substituting a
     * secret-dependent branch for a mask known to be all ones or zero. */
    volatile uint32_t mask = 0u - flag;
    return mask;
}

static inline void limbs_select_masked(uint32_t *out, const uint32_t *a, const uint32_t *b, uint32_t mask) {
    unsigned i;

    for (i = 0; i < LIMB_COUNT; ++i) {
        out[i] = (a[i] & ~mask) | (b[i] & mask);
    }
}

static inline void limbs_select(uint32_t *out, const uint32_t *a, const uint32_t *b, uint32_t flag) {
    limbs_select_masked(out, a, b, limbs_mask(flag));
}

static inline uint32_t limbs_equal(const uint32_t *a, const uint32_t *b) {
    uint32_t diff = 0;
    unsigned i;

    for (i = 0; i < LIMB_COUNT; ++i) {
        diff |= a[i] ^ b[i];
    }
    return (uint32_t)(((uint64_t)diff - 1u) >> 63);
}

static inline void limbs_decode(uint32_t *out, const uint8_t *bytes) {
    unsigned i;

    for (i = 0; i < LIMB_COUNT; ++i) {
        out[i] = 0;
    }
    for (i = 0; i < LIMB_BYTES; ++i) {
        out[i / 4] |= (uint32_t)bytes[LIMB_BYTES - 1 - i] << (8 * (i % 4));
    }
}

static inline void limbs_encode(uint8_t *bytes, const uint32_t *in) {
    unsigned i;

    for (i = 0; i < LIMB_BYTES; ++i) {
        bytes[LIMB_BYTES - 1 - i] = (uint8_t)(in[i / 4] >> (8 * (i % 4)));
    }
}

/* Add b masked by an all-ones or all-zero word, modulo 2^(32 * LIMB_COUNT). */
static inline void limbs_add(uint32_t *out, const uint32_t *a, const uint32_t *b, uint32_t mask) {
    uint64_t carry = 0;
    unsigned i;

    for (i = 0; i < LIMB_COUNT; ++i) {
        carry += (uint64_t)a[i] + (b[i] & mask);
        out[i] = (uint32_t)carry;
        carry >>= LIMB_BITS;
    }
}

/* Subtract modulo the limb radix and return 1 if there was a borrow. */
static inline uint32_t limbs_sub(uint32_t *out, const uint32_t *a, const uint32_t *b) {
    uint64_t borrow = 0;
    unsigned i;

    for (i = 0; i < LIMB_COUNT; ++i) {
        uint64_t diff = (uint64_t)a[i] - b[i] - borrow;
        out[i] = (uint32_t)diff;
        borrow = diff >> 63;
    }
    return (uint32_t)borrow;
}

/* Output is a distinct double-width buffer. */
static inline void limbs_mul(uint32_t *product, const uint32_t *a, const uint32_t *b) {
    unsigned i, j;

    for (i = 0; i < LIMB_COUNT; ++i) {
        product[i] = 0;
    }
    /* Each step sums one 32x32 product, one stored limb and one carry.
     * Their combined maximum is UINT64_MAX. */
    for (i = 0; i < LIMB_COUNT; ++i) {
        uint64_t acc = 0;
        for (j = 0; j < LIMB_COUNT; ++j) {
            acc += (uint64_t)a[i] * b[j] + product[i + j];
            product[i + j] = (uint32_t)acc;
            acc >>= LIMB_BITS;
        }
        product[i + LIMB_COUNT] = (uint32_t)acc;
    }
}

#endif
