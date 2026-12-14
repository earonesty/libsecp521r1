#include "field.h"
#include "testutil.h"

#include <openssl/bn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s (case %u)\n", __FILE__, __LINE__, #condition, test_case); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static unsigned test_case;

#ifdef SECP521R1_TEST_FIELD_REFERENCE
#include "field_reference.h"

static void check_portable(const fe *result, const fe *a, const fe *b, field_ref_op op) {
    uint8_t actual[FE_BYTES], left[FE_BYTES], right[FE_BYTES], expected[FE_BYTES];

    fe_encode(actual, result);
    fe_encode(left, a);
    fe_encode(right, b);
    field_reference(expected, left, right, op);
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
}
#endif

static void check_encoded(const fe *value, const BIGNUM *want) {
    uint8_t actual[FE_BYTES], expected[FE_BYTES];

    CHECK(BN_bn2binpad(want, expected, sizeof(expected)) == FE_BYTES);
    fe_encode(actual, value);
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
}

static void decode_bn(fe *value, const BIGNUM *number) {
    uint8_t encoded[FE_BYTES];

    CHECK(BN_bn2binpad(number, encoded, sizeof(encoded)) == FE_BYTES);
    CHECK(fe_decode(value, encoded));
    check_encoded(value, number);
}

static void check_fused(const fe *a, const fe *b, const BIGNUM *x, const BIGNUM *y,
                        const BIGNUM *prime, BN_CTX *ctx) {
    fe result;
    BIGNUM *scaled, *want;
    unsigned shift;

    BN_CTX_start(ctx);
    scaled = BN_CTX_get(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    CHECK(BN_mod_add(scaled, x, y, prime, ctx));
    CHECK(BN_mod_sub(want, x, y, prime, ctx));
    CHECK(BN_mod_mul(want, want, scaled, prime, ctx));
    CHECK(BN_mul_word(want, 3) && BN_nnmod(want, want, prime, ctx));
    result = *a;
    fe_mul3_sum_diff(&result, &result, b);
    check_encoded(&result, want);
    CHECK(BN_mod_sqr(want, scaled, prime, ctx));
    CHECK(BN_mod_sub(want, want, scaled, prime, ctx));
    result = *b;
    fe_square_sum_sub_sum(&result, a, &result, a, &result);
    check_encoded(&result, want);
    CHECK(BN_mod_sqr(scaled, y, prime, ctx));
    CHECK(BN_mod_lshift(scaled, scaled, 3, prime, ctx));
    CHECK(BN_mod_lshift(want, y, 2, prime, ctx));
    CHECK(BN_mod_sub(want, want, x, prime, ctx));
    CHECK(BN_mod_mul(want, x, want, prime, ctx));
    CHECK(BN_mod_sub(want, want, scaled, prime, ctx));
    result = *b;
    fe_jacobian_double_y(&result, a, &result, a, &result);
    check_encoded(&result, want);

    for (shift = 1; shift <= 3; ++shift) {
        CHECK(BN_mod_lshift(scaled, y, (int)shift, prime, ctx));
        CHECK(BN_mod_sqr(want, x, prime, ctx));
        CHECK(BN_mod_sub(want, want, scaled, prime, ctx));
        result = *b;
        fe_square_sub_scaled(&result, a, &result, shift);
        check_encoded(&result, want);
    }
    BN_CTX_end(ctx);
}

static void check_pair(const BIGNUM *x, const BIGNUM *y, const BIGNUM *prime, BN_CTX *ctx) {
    fe a, b, result;
    BIGNUM *want;
    unsigned shift;

    ++test_case;
    BN_CTX_start(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    decode_bn(&a, x);
    decode_bn(&b, y);
    check_fused(&a, &b, x, y, prime, ctx);

    CHECK(BN_mod_add(want, x, y, prime, ctx));
    fe_add(&result, &a, &b);
    check_encoded(&result, want);
#ifdef SECP521R1_TEST_FIELD_REFERENCE
    check_portable(&result, &a, &b, FIELD_REF_ADD);
#endif
    result = a;
    fe_add(&result, &result, &b);
    check_encoded(&result, want);
    result = b;
    fe_add(&result, &a, &result);
    check_encoded(&result, want);

    CHECK(BN_mod_sub(want, x, y, prime, ctx));
    fe_sub(&result, &a, &b);
    check_encoded(&result, want);
    result = a;
    fe_sub(&result, &result, &b);
    check_encoded(&result, want);
    result = b;
    fe_sub(&result, &a, &result);
    check_encoded(&result, want);

    for (shift = 1; shift <= 3; ++shift) {
        CHECK(BN_mod_lshift(want, x, (int)shift, prime, ctx));
        fe_scale_pow2(&result, &a, shift);
        check_encoded(&result, want);
        result = a;
        fe_scale_pow2(&result, &result, shift);
        check_encoded(&result, want);
    }

    CHECK(BN_mod_mul(want, x, y, prime, ctx));
    fe_mul(&result, &a, &b);
    check_encoded(&result, want);
#ifdef SECP521R1_TEST_FIELD_REFERENCE
    check_portable(&result, &a, &b, FIELD_REF_MUL);
#endif
    result = a;
    fe_mul(&result, &result, &b);
    check_encoded(&result, want);
    result = b;
    fe_mul(&result, &a, &result);
    check_encoded(&result, want);

    CHECK(BN_mod_sqr(want, x, prime, ctx));
    fe_square(&result, &a);
    check_encoded(&result, want);
#ifdef SECP521R1_TEST_FIELD_REFERENCE
    check_portable(&result, &a, &b, FIELD_REF_SQUARE);
#endif

    CHECK(fe_equal(&a, &b) == (uint32_t)(BN_cmp(x, y) == 0));
    result = a;
    fe_select(&result, &result, &b, 0);
    check_encoded(&result, x);
    fe_select(&result, &b, &result, 0);
    check_encoded(&result, y);
    fe_select(&result, &result, &a, 1);
    check_encoded(&result, x);
    fe_select(&result, &a, &b, 1);
    check_encoded(&result, y);
    BN_CTX_end(ctx);
}

static void check_add_modulus(void) {
    const fe zero = {{0}};
    fe p = FE_CONST(UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX,
                    UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_C(511));
    const fe previous = FE_CONST(UINT64_MAX - 1u, UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_C(511));
    fe result;

    fe_add(&result, &p, &zero);
    CHECK(fe_is_zero(&result));
    fe_add(&result, &p, &previous);
    CHECK(fe_equal(&result, &previous));
    fe_add(&p, &p, &p);
    CHECK(fe_is_zero(&p));
}

#ifdef SECP521R1_FIELD_WIDE
static void check_wide_zero(void) {
    const fe zero = {{0}};
    unsigned k, i;

    /* The normalized radix digits for k*p have up to 60 top bits.
     * Check the exact multiples and their immediate neighbors. */
    CHECK(fe_is_zero(&zero));
    for (k = 1; k <= 8; ++k) {
        fe value;

        value.limb[0] = (UINT64_C(1) << 58) - k;
        for (i = 1; i < FE_WIDE_LIMBS - 1; ++i) {
            value.limb[i] = FE_WIDE_MASK;
        }
        value.limb[FE_WIDE_LIMBS - 1] = ((uint64_t)k << 57) - 1;
        CHECK(fe_is_zero(&value));
        ++value.limb[0];
        CHECK(!fe_is_zero(&value));
        value.limb[0] -= 2;
        CHECK(!fe_is_zero(&value));
    }
}

static void check_wide_bounds(const BIGNUM *prime, BN_CTX *ctx) {
    const uint64_t max = (UINT64_C(1) << 60) - 1;
    const fe a = {{max, max, max, max, max, max, max, max, max}};
    const fe b = {{0, max, 0, max, 0, max, 0, max, 0}};
    const fe zero = {{0}};
    fe result;
    BIGNUM *x, *y, *word, *want;
    unsigned i;

    BN_CTX_start(ctx);
    x = BN_CTX_get(ctx);
    y = BN_CTX_get(ctx);
    word = BN_CTX_get(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    BN_zero(x);
    BN_zero(y);
    CHECK(BN_set_bit(word, 60) && BN_sub_word(word, 1));
    for (i = FE_WIDE_LIMBS; i > 0; --i) {
        CHECK(BN_lshift(x, x, 58) && BN_lshift(y, y, 58));
        CHECK(BN_add(x, x, word));
        if (b.limb[i - 1] != 0) {
            CHECK(BN_add(y, y, word));
        }
    }
    CHECK(BN_nnmod(want, x, prime, ctx));
    check_encoded(&a, want);
    CHECK(fe_is_odd(&a) == (uint32_t)BN_is_odd(want));
    CHECK(BN_mod_inverse(want, x, prime, ctx) == want);
    result = a;
    fe_inverse(&result, &result);
    check_encoded(&result, want);
    CHECK(BN_mod_add(want, x, y, prime, ctx));
    fe_add(&result, &a, &b);
    check_encoded(&result, want);
    CHECK(BN_mod_sub(want, y, x, prime, ctx));
    fe_sub(&result, &b, &a);
    check_encoded(&result, want);
    CHECK(BN_mod_mul(want, x, y, prime, ctx));
    fe_mul(&result, &a, &b);
    check_encoded(&result, want);
    CHECK(BN_mod_sqr(want, x, prime, ctx));
    fe_square(&result, &a);
    check_encoded(&result, want);
    CHECK(BN_mod_lshift(want, x, 3, prime, ctx));
    fe_scale_pow2(&result, &a, 3);
    check_encoded(&result, want);
    check_fused(&a, &b, x, y, prime, ctx);
    check_fused(&a, &a, x, x, prime, ctx);
    /* Maximize the wide Y product while contributing no square. */
    CHECK(BN_mod_sqr(want, x, prime, ctx));
    CHECK(BN_mod_lshift(want, want, 2, prime, ctx));
    result = a;
    fe_jacobian_double_y(&result, &result, &result, &zero, &zero);
    check_encoded(&result, want);
    /* Exercise the maximum square with a zero product. */
    BN_zero(word);
    CHECK(BN_mod_sqr(want, x, prime, ctx));
    CHECK(BN_mod_lshift(want, want, 3, prime, ctx));
    CHECK(BN_mod_sub(want, word, want, prime, ctx));
    result = a;
    fe_jacobian_double_y(&result, &zero, &zero, &a, &result);
    check_encoded(&result, want);
    BN_CTX_end(ctx);
}
#endif

static void check_sqrt(const BIGNUM *x, const BIGNUM *prime, BN_CTX *ctx) {
    fe result;
    uint8_t bytes[FE_BYTES];
    BIGNUM *root, *squared;
    int symbol = BN_kronecker(x, prime, ctx);

    CHECK(symbol >= -1 && symbol <= 1);
    BN_CTX_start(ctx);
    root = BN_CTX_get(ctx);
    squared = BN_CTX_get(ctx);
    CHECK(squared != NULL);

    decode_bn(&result, x);
    CHECK(fe_sqrt(&result, &result) == (uint32_t)(symbol >= 0));
    if (symbol >= 0) {
        fe_encode(bytes, &result);
        CHECK(BN_bin2bn(bytes, sizeof(bytes), root) != NULL);
        CHECK(BN_cmp(root, prime) < 0);
        CHECK(BN_mod_sqr(squared, root, prime, ctx));
        CHECK(BN_cmp(squared, x) == 0);
    } else {
        CHECK(fe_is_zero(&result));
    }
    BN_CTX_end(ctx);
}

static void check_powers(const BIGNUM *x, const BIGNUM *prime, BN_CTX *ctx) {
    fe a, result;
    BIGNUM *want, *zero;

    ++test_case;
    BN_CTX_start(ctx);
    want = BN_CTX_get(ctx);
    zero = BN_CTX_get(ctx);
    CHECK(zero != NULL);
    BN_zero(zero);

    decode_bn(&a, x);
    CHECK(fe_is_zero(&a) == (uint32_t)BN_is_zero(x));
    CHECK(BN_mod_sub(want, zero, x, prime, ctx));
    result = a;
    fe_negate(&result, &result);
    check_encoded(&result, want);

    CHECK(BN_mod_sqr(want, x, prime, ctx));
    result = a;
    fe_square(&result, &result);
    check_encoded(&result, want);
    check_sqrt(want, prime, ctx);
    check_sqrt(x, prime, ctx);

    if (BN_is_zero(x)) {
        BN_zero(want);
    } else {
        CHECK(BN_mod_inverse(want, x, prime, ctx) == want);
    }
    fe_inverse(&result, &a);
    check_encoded(&result, want);
    fe_inverse(&a, &a);
    check_encoded(&a, want);
    BN_CTX_end(ctx);
}

static void check_rejection(const BIGNUM *invalid, const BIGNUM *zero) {
    uint8_t bytes[FE_BYTES];
    fe value;

    memset(&value, 0xff, sizeof(value));
    CHECK(BN_bn2binpad(invalid, bytes, sizeof(bytes)) == FE_BYTES);
    CHECK(!fe_decode(&value, bytes));
    check_encoded(&value, zero);
}

static void generate(BIGNUM *value, const BIGNUM *prime, BN_CTX *ctx, uint32_t *state) {
    uint8_t bytes[FE_BYTES];

    test_random_bytes(bytes, sizeof(bytes), state);
    bytes[0] &= 1;
    CHECK(BN_bin2bn(bytes, sizeof(bytes), value) != NULL);
    CHECK(BN_nnmod(value, value, prime, ctx));
}

int main(void) {
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *prime, *x, *y;
    BIGNUM *edges[12];
    const int bit_positions[] = {0, 31, 32, 255, 256, 519, 520};
    uint32_t state = UINT32_C(0x12678abc);
    unsigned i, j;

    check_add_modulus();
    CHECK(ctx != NULL);
    BN_CTX_start(ctx);
    prime = BN_CTX_get(ctx);
    x = BN_CTX_get(ctx);
    y = BN_CTX_get(ctx);
    for (i = 0; i < sizeof(edges) / sizeof(edges[0]); ++i) {
        edges[i] = BN_CTX_get(ctx);
    }
    CHECK(edges[11] != NULL);

    CHECK(BN_set_bit(prime, 521));
    CHECK(BN_sub_word(prime, 1));
#ifdef SECP521R1_FIELD_WIDE
    check_wide_zero();
    check_wide_bounds(prime, ctx);
#endif
    BN_zero(edges[0]);
    for (i = 0; i < sizeof(bit_positions) / sizeof(bit_positions[0]); ++i) {
        CHECK(BN_set_bit(edges[i + 1], bit_positions[i]));
    }
    CHECK(BN_copy(edges[8], prime) != NULL);
    CHECK(BN_sub_word(edges[8], 1));
    /* Squaring p - 2^29 has residue 2^58, a wide-limb boundary. */
    CHECK(BN_copy(edges[9], prime) != NULL);
    CHECK(BN_sub_word(edges[9], 1u << 29));
    /* (p - 2)(p - 2^520) spills during the second wide fold and
     * reduces to one. The ordered edge pairs exercise both orders. */
    CHECK(BN_copy(edges[10], prime) != NULL);
    CHECK(BN_sub_word(edges[10], 2));
    CHECK(BN_sub(edges[11], prime, edges[7]));

    check_rejection(prime, edges[0]);
    CHECK(BN_copy(x, prime) != NULL);
    CHECK(BN_add_word(x, 1));
    check_rejection(x, edges[0]);
    CHECK(BN_set_bit(x, 527));
    check_rejection(x, edges[0]);

    for (i = 0; i < sizeof(edges) / sizeof(edges[0]); ++i) {
        check_powers(edges[i], prime, ctx);
        for (j = 0; j < sizeof(edges) / sizeof(edges[0]); ++j) {
            check_pair(edges[i], edges[j], prime, ctx);
        }
    }
    /* Exercise each portable packing boundary, including bit 319 in
     * the 32-bit output word that spans three packed digits. */
    for (i = 29; i <= 493; i += 29) {
        BN_zero(x);
        CHECK(BN_set_bit(x, (int)i - 1) && BN_set_bit(x, (int)i));
        check_pair(x, edges[7], prime, ctx);
    }
    BN_zero(x);
    BN_zero(y);
    CHECK(BN_set_bit(x, 159) && BN_set_bit(y, 160));
    check_pair(x, y, prime, ctx);

    for (i = 0; i < 10000; ++i) {
        generate(x, prime, ctx, &state);
        generate(y, prime, ctx, &state);
        check_pair(x, y, prime, ctx);
    }
    for (i = 0; i < 128; ++i) {
        generate(x, prime, ctx, &state);
        check_powers(x, prime, ctx);
    }
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    printf("Field addition, subtraction, multiplication, powers and selection matched OpenSSL BIGNUM (%u cases)\n", test_case);
    return EXIT_SUCCESS;
}
