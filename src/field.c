#include "field.h"
#include "clear.h"

#include "inverse.h"

#ifdef SECP521R1_X86_64_ASM
#include "x86_64/field_words.h"

void secp521r1_x86_inverse(uint64_t out[NATIVE_FE_WORDS], const uint64_t in[NATIVE_FE_WORDS]);
#endif

enum { TOP_BITS = 9, TOP_MASK = (1 << TOP_BITS) - 1 };

static const fe fe_zero = {{0}};

int fe_decode(fe *out, const uint8_t bytes[FE_BYTES]) {
    uint32_t words[FE_LIMBS];
    uint32_t all_ones = UINT32_MAX;
    unsigned i;

    limbs_decode(words, bytes);
    for (i = 0; i < FE_LIMBS - 1; ++i) {
        all_ones &= words[i];
    }
    if (words[FE_LIMBS - 1] > TOP_MASK ||
        (words[FE_LIMBS - 1] == TOP_MASK && all_ones == UINT32_MAX)) {
        *out = (fe){{0}};
        return 0;
    }
    fe_import_words(out, words);
    return 1;
}

void fe_encode(uint8_t bytes[FE_BYTES], const fe *in) {
    uint32_t words[FE_LIMBS];

    fe_export_words(words, in);
    limbs_encode(bytes, words);
    secure_clear(words, sizeof(words));
}

void fe_decode_reduce(fe *out, const uint8_t bytes[FE_BYTES]) {
    uint32_t words[FE_LIMBS];

    limbs_decode(words, bytes);
    fe_import_words(out, words);
    fe_add(out, out, &fe_zero);
    secure_clear(words, sizeof(words));
}

#ifndef SECP521R1_FIELD_WIDE
void fe_import_words(fe *out, const uint32_t words[FE_LIMBS]) {
    unsigned i;

    for (i = 0; i < FE_LIMBS; ++i) {
        out->limb[i] = words[i];
    }
}

void fe_export_words(uint32_t words[FE_LIMBS], const fe *in) {
    unsigned i;

    for (i = 0; i < FE_LIMBS; ++i) {
        words[i] = in->limb[i];
    }
}

uint32_t fe_is_odd(const fe *in) {
    return in->limb[0] & 1u;
}

void fe_sub(fe *out, const fe *a, const fe *b) {
    uint64_t carry = 0;
    uint32_t mask;
    unsigned i;

    /* Compute the difference modulo the limb radix, then add p if
     * it was negative. The same radix discards the corrective carry. */
    mask = limbs_mask(limbs_sub(out->limb, a->limb, b->limb));
    for (i = 0; i < FE_LIMBS - 1; ++i) {
        carry += (uint64_t)out->limb[i] + mask;
        out->limb[i] = (uint32_t)carry;
        carry >>= LIMB_BITS;
    }
    out->limb[FE_LIMBS - 1] += (uint32_t)carry + (mask & TOP_MASK);
}

void fe_scale_pow2(fe *out, const fe *a, unsigned shift) {
    const uint32_t wrap = a->limb[FE_LIMBS - 1] >> (TOP_BITS - shift);
    unsigned i;

    /* Since 2^521 = 1 modulo p, scaling rotates the 521 bits. A
     * rotation cannot turn a canonical value into the all-ones p. */
    for (i = FE_LIMBS - 1; i > 0; --i) {
        out->limb[i] = (a->limb[i] << shift) | (a->limb[i - 1] >> (LIMB_BITS - shift));
    }
    out->limb[FE_LIMBS - 1] &= TOP_MASK;
    out->limb[0] = (a->limb[0] << shift) | wrap;
}

uint32_t fe_equal(const fe *a, const fe *b) {
    return limbs_equal(a->limb, b->limb);
}

void fe_select(fe *out, const fe *a, const fe *b, uint32_t flag) {
    limbs_select(out->limb, a->limb, b->limb, flag);
}

uint32_t fe_is_zero(const fe *a) {
    return fe_equal(a, &fe_zero);
}

void fe_mul3_sum_diff(fe *out, const fe *a, const fe *b) {
    fe sum, difference, product, twice;

    fe_add(&sum, a, b);
    fe_sub(&difference, a, b);
    fe_mul(&product, &sum, &difference);
    fe_scale_pow2(&twice, &product, 1);
    fe_add(out, &product, &twice);
}

void fe_square_sum_sub_sum(fe *out, const fe *a, const fe *b, const fe *c, const fe *d) {
    fe sum, subtract;

    fe_add(&sum, a, b);
    fe_add(&subtract, c, d);
    fe_square(out, &sum);
    fe_sub(out, out, &subtract);
}

void fe_square_sub_scaled(fe *out, const fe *a, const fe *b, unsigned shift) {
    fe scaled;

    fe_scale_pow2(&scaled, b, shift);
    fe_square(out, a);
    fe_sub(out, out, &scaled);
}

void fe_jacobian_double_y(fe *out, const fe *alpha, const fe *beta, const fe *x, const fe *gamma) {
    fe difference, square;

    fe_scale_pow2(&difference, beta, 2);
    fe_sub(&difference, &difference, x);
    fe_square(&square, gamma);
    fe_scale_pow2(&square, &square, 3);
    fe_mul(out, alpha, &difference);
    fe_sub(out, out, &square);
}

#endif

void fe_negate(fe *out, const fe *a) {
    fe_sub(out, &fe_zero, a);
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
#ifdef SECP521R1_X86_64_ASM
    const uint64_t keep = UINT64_C(0x100000001) * limbs_mask(fe_is_zero(a) ^ 1u);
    uint64_t words[NATIVE_FE_WORDS];
    unsigned i;

    /* The assembly inverse requires a nonzero residue. Substitute one
     * for zero and clear the corresponding output with the same mask. */
    native_pack(words, a);
    words[0] |= UINT64_C(1) & ~keep;
    secp521r1_x86_inverse(words, words);
    for (i = 0; i < NATIVE_FE_WORDS; ++i) {
        words[i] &= keep;
    }
    native_unpack(out, words);
    secure_clear(words, sizeof(words));
#else
    static const uint32_t prime[FE_LIMBS] = {
        UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
        UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
        UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, 511
    };
    uint32_t words[FE_LIMBS];

    fe_export_words(words, a);
    inverse_fixed(words, words, prime, UINT64_MAX);
    fe_import_words(out, words);
    secure_clear(words, sizeof(words));
#endif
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
