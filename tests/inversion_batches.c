/* Inspect the production batch routines directly, without changing their
 * visibility or adding hooks to the library. This translation unit uses
 * the same backend definitions as the rest of the CMake test suite. */
#include "../src/inverse.c"
#include "testutil.h"

#include <openssl/bn.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static void words_from_bn(uint32_t words[LIMB_COUNT], const BIGNUM *value) {
    uint8_t bytes[LIMB_COUNT * 4];
    unsigned i;

    CHECK(BN_bn2lebinpad(value, bytes, sizeof(bytes)) == sizeof(bytes));
    for (i = 0; i < LIMB_COUNT; ++i) {
        words[i] = (uint32_t)bytes[4 * i] | ((uint32_t)bytes[4 * i + 1] << 8) |
            ((uint32_t)bytes[4 * i + 2] << 16) | ((uint32_t)bytes[4 * i + 3] << 24);
    }
}

static void words_to_bn(BIGNUM *value, const uint32_t words[LIMB_COUNT]) {
    uint8_t bytes[LIMB_COUNT * 4];
    unsigned i, j;

    for (i = 0; i < LIMB_COUNT; ++i) {
        for (j = 0; j < 4; ++j) {
            bytes[4 * i + j] = (uint8_t)(words[i] >> (8 * j));
        }
    }
    CHECK(BN_lebin2bn(bytes, sizeof(bytes), value) == value);
}

static void digits_to_bn(BIGNUM *value, const signed_digits *digits, BIGNUM *tmp) {
    unsigned i, j;

    BN_zero(value);
    for (i = DIGITS; i > 0; --i) {
        inv_digit digit = digits->digit[i - 1];
        inv_word magnitude = digit < 0 ? (inv_word)0 - (inv_word)digit : (inv_word)digit;
        uint8_t bytes[sizeof(magnitude)];

        for (j = 0; j < sizeof(bytes); ++j) {
            bytes[j] = (uint8_t)(magnitude >> (8 * j));
        }
        CHECK(BN_lebin2bn(bytes, sizeof(bytes), tmp) == tmp);
        BN_set_negative(tmp, digit < 0);
        CHECK(BN_lshift(value, value, DIGIT_BITS));
        CHECK(BN_add(value, value, tmp));
    }
}

/* Independent, full-precision divsteps. Matrix numerators are computed
 * without masks or discarded low words, starting at the batch scale. */
static int reference_steps(BIGNUM *f, BIGNUM *g, int delta, transition *out, BIGNUM *tmp) {
    int64_t u = INT64_C(1) << (DIGIT_BITS - BATCH_STEPS), v = 0, q = 0, r = u;
    unsigned i;

    for (i = 0; i < BATCH_STEPS; ++i) {
        int odd = BN_is_odd(g);

        if (delta > 0 && odd) {
            int64_t new_q = q - u, new_r = r - v;

            CHECK(BN_sub(tmp, g, f));
            CHECK(BN_copy(f, g) == f);
            CHECK(!BN_is_odd(tmp) && BN_rshift1(g, tmp));
            delta = 1 - delta;
            u = 2 * q;
            v = 2 * r;
            q = new_q;
            r = new_r;
        } else {
            if (odd) {
                CHECK(BN_add(g, g, f));
                q += u;
                r += v;
            }
            CHECK(!BN_is_odd(g) && BN_rshift1(g, g));
            ++delta;
            u *= 2;
            v *= 2;
        }
        CHECK(BN_is_odd(f));
    }
    CHECK(u >= INV_MIN && u <= INV_MAX && v >= INV_MIN && v <= INV_MAX &&
          q >= INV_MIN && q <= INV_MAX && r >= INV_MIN && r <= INV_MAX);
    *out = (transition){(inv_digit)u, (inv_digit)v, (inv_digit)q, (inv_digit)r};
    return delta;
}

static void check_coefficient(const signed_digits *coefficient, const BIGNUM *value,
                              const BIGNUM *input, const BIGNUM *modulus,
                              const BIGNUM *lower, BN_CTX *ctx) {
    BIGNUM *representative, *tmp, *want;

    BN_CTX_start(ctx);
    representative = BN_CTX_get(ctx);
    tmp = BN_CTX_get(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    digits_to_bn(representative, coefficient, tmp);
    CHECK(BN_cmp(representative, lower) > 0 && BN_cmp(representative, modulus) < 0);
    CHECK(BN_mul(tmp, representative, input, ctx));
    CHECK(BN_nnmod(representative, tmp, modulus, ctx));
    CHECK(BN_nnmod(want, value, modulus, ctx));
    CHECK(BN_cmp(representative, want) == 0);
    BN_CTX_end(ctx);
}

static void check_case(const BIGNUM *input, const BIGNUM *modulus, uint64_t inverse, BN_CTX *ctx) {
    uint32_t input_words[LIMB_COUNT], modulus_words[LIMB_COUNT], result[LIMB_COUNT];
    signed_digits m, f, g, d = {{0}}, e = {{1}};
    inv_word negative_delta = (inv_word)0 - 1;
    int delta = 1;
    BIGNUM *reference_f, *reference_g, *actual, *tmp, *lower, *want;
    unsigned i;

    BN_CTX_start(ctx);
    reference_f = BN_CTX_get(ctx);
    reference_g = BN_CTX_get(ctx);
    actual = BN_CTX_get(ctx);
    tmp = BN_CTX_get(ctx);
    lower = BN_CTX_get(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    CHECK(BN_copy(reference_f, modulus) == reference_f && BN_copy(reference_g, input) == reference_g);
    CHECK(BN_lshift1(lower, modulus));
    BN_set_negative(lower, 1);
    words_from_bn(input_words, input);
    words_from_bn(modulus_words, modulus);
    import_digits(&m, modulus_words);
    f = m;
    import_digits(&g, input_words);

    for (i = 0; i < BATCHES; ++i) {
        transition t, expected;

        negative_delta = divsteps(&t, negative_delta, (inv_word)f.digit[0], (inv_word)g.digit[0]);
        delta = reference_steps(reference_f, reference_g, delta, &expected, tmp);
        CHECK(signed_word(negative_delta) == -delta &&
              t.u == expected.u && t.v == expected.v && t.q == expected.q && t.r == expected.r);
        apply(&f, &g, &t, NULL, 0);
        digits_to_bn(actual, &f, tmp);
        CHECK(BN_cmp(actual, reference_f) == 0);
        digits_to_bn(actual, &g, tmp);
        CHECK(BN_cmp(actual, reference_g) == 0);

        apply(&d, &e, &t, &m, (inv_word)inverse);
        check_coefficient(&d, reference_f, input, modulus, lower, ctx);
        check_coefficient(&e, reference_g, input, modulus, lower, ctx);
    }
    CHECK(BN_is_zero(reference_g));
    if (BN_is_zero(input)) {
        CHECK(BN_cmp(reference_f, modulus) == 0);
        BN_zero(want);
    } else {
        CHECK(BN_abs_is_word(reference_f, 1));
        CHECK(BN_mod_inverse(want, input, modulus, ctx) == want);
    }

    normalize(&d, &m, f.digit[DIGITS - 1]);
    digits_to_bn(actual, &d, tmp);
    CHECK(BN_cmp(actual, want) == 0);
    export_digits(result, &d);
    words_to_bn(actual, result);
    CHECK(BN_cmp(actual, want) == 0);

    inverse_fixed(result, input_words, modulus_words, inverse);
    words_to_bn(actual, result);
    CHECK(BN_cmp(actual, want) == 0);
    inverse_fixed(input_words, input_words, modulus_words, inverse);
    words_to_bn(actual, input_words);
    CHECK(BN_cmp(actual, want) == 0);
    BN_CTX_end(ctx);
}

static void check_modulus(const BIGNUM *modulus, uint64_t inverse, BN_CTX *ctx) {
    static const unsigned bit_positions[] = {1, 29, 30, 31, 32, 59, 60, 61, 62, 63, 64, 510, 520};
    uint32_t seed = 0x521f1a3bu;
    uint8_t bytes[LIMB_BYTES];
    BIGNUM *input = BN_new();
    unsigned i;

    CHECK(input != NULL);
    for (i = 0; i < 3; ++i) {
        CHECK(BN_set_word(input, i));
        check_case(input, modulus, inverse, ctx);
    }
    CHECK(BN_copy(input, modulus) == input);
    for (i = 0; i < 2; ++i) {
        CHECK(BN_sub_word(input, 1));
        check_case(input, modulus, inverse, ctx);
    }
    for (i = 0; i < sizeof(bit_positions) / sizeof(bit_positions[0]); ++i) {
        BN_zero(input);
        CHECK(BN_set_bit(input, (int)bit_positions[i]));
        check_case(input, modulus, inverse, ctx);
        CHECK(BN_sub_word(input, 1));
        check_case(input, modulus, inverse, ctx);
    }
    for (i = 0; i < 32; ++i) {
        test_random_bytes(bytes, sizeof(bytes), &seed);
        CHECK(BN_bin2bn(bytes, sizeof(bytes), input) == input);
        CHECK(BN_nnmod(input, input, modulus, ctx));
        check_case(input, modulus, inverse, ctx);
    }
    BN_free(input);
}

int main(void) {
    BIGNUM *prime = BN_new(), *order = NULL;
    BN_CTX *ctx = BN_CTX_new();

    CHECK(prime != NULL && ctx != NULL);
    CHECK(BN_set_bit(prime, 521) && BN_sub_word(prime, 1));
    CHECK(BN_hex2bn(&order, "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                         "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409") > 0);
    check_modulus(prime, UINT64_MAX, ctx);
    check_modulus(order, UINT64_C(0x22d0a33286566a39), ctx);
    BN_free(order);
    BN_free(prime);
    BN_CTX_free(ctx);
    return EXIT_SUCCESS;
}
