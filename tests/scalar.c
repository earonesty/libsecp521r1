#include "scalar.h"
#include "testutil.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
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

static void check_encoded(const scalar *value, const BIGNUM *want) {
    uint8_t actual[SCALAR_BYTES], expected[SCALAR_BYTES];

    CHECK(BN_bn2binpad(want, expected, sizeof(expected)) == SCALAR_BYTES);
    scalar_encode(actual, value);
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
}

static void decode_bn(scalar *value, const BIGNUM *number) {
    uint8_t encoded[SCALAR_BYTES];

    CHECK(BN_bn2binpad(number, encoded, sizeof(encoded)) == SCALAR_BYTES);
    CHECK(scalar_decode(value, encoded));
    check_encoded(value, number);
}

static void check_decoders(const uint8_t *bytes, const BIGNUM *n, BN_CTX *ctx) {
    scalar strict, reduced;
    BIGNUM *raw, *want;
    int valid;

    ++test_case;
    BN_CTX_start(ctx);
    raw = BN_CTX_get(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    CHECK(BN_bin2bn(bytes, SCALAR_BYTES, raw) != NULL);
    valid = BN_cmp(raw, n) < 0;

    memset(&strict, 0xff, sizeof(strict));
    CHECK(scalar_decode(&strict, bytes) == (uint32_t)valid);
    if (valid) {
        check_encoded(&strict, raw);
    } else {
        CHECK(scalar_is_zero(&strict));
    }
    CHECK(BN_nnmod(want, raw, n, ctx));
    scalar_decode_reduce(&reduced, bytes);
    check_encoded(&reduced, want);
    BN_CTX_end(ctx);
}

static void check_pair(const BIGNUM *x, const BIGNUM *y, const BIGNUM *n,
                       const BIGNUM *half, BN_CTX *ctx) {
    static const struct operations {
        void (*operation)(scalar *, const scalar *, const scalar *);
        int (*oracle)(BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
    } operations[] = {
        {scalar_add, BN_mod_add}, {scalar_sub, BN_mod_sub}, {scalar_mul, BN_mod_mul}
    };
    scalar a, b, result;
    BIGNUM *want;
    unsigned i;

    ++test_case;
    BN_CTX_start(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    decode_bn(&a, x);
    decode_bn(&b, y);
    for (i = 0; i < sizeof(operations) / sizeof(operations[0]); ++i) {
        CHECK(operations[i].oracle(want, x, y, n, ctx));
        operations[i].operation(&result, &a, &b);
        check_encoded(&result, want);
        result = a;
        operations[i].operation(&result, &result, &b);
        check_encoded(&result, want);
        result = b;
        operations[i].operation(&result, &a, &result);
        check_encoded(&result, want);
    }

    CHECK(scalar_equal(&a, &b) == (uint32_t)(BN_cmp(x, y) == 0));
    CHECK(scalar_is_zero(&a) == (uint32_t)BN_is_zero(x));
    CHECK(scalar_is_high(&a) == (uint32_t)(BN_cmp(x, half) > 0));
    result = a;
    scalar_select(&result, &result, &b, 0);
    check_encoded(&result, x);
    scalar_select(&result, &a, &result, 1);
    check_encoded(&result, x);
    scalar_select(&result, &result, &b, 1);
    check_encoded(&result, y);

    BN_zero(want);
    CHECK(BN_mod_sub(want, want, x, n, ctx));
    result = a;
    scalar_negate(&result, &result);
    check_encoded(&result, want);
    BN_CTX_end(ctx);
}

static void check_inverse(const BIGNUM *x, const BIGNUM *n, BN_CTX *ctx) {
    scalar a, inverse, var_in_place;
    BIGNUM *want;

    ++test_case;
    BN_CTX_start(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    decode_bn(&a, x);
    if (BN_is_zero(x)) {
        BN_zero(want);
    } else {
        CHECK(BN_mod_inverse(want, x, n, ctx) == want);
    }
    scalar_inverse(&inverse, &a);
    check_encoded(&inverse, want);
    scalar_inverse_var(&inverse, &a);
    check_encoded(&inverse, want);
    scalar_inverse_binary_var(&inverse, &a);
    check_encoded(&inverse, want);
    var_in_place = a;
    scalar_inverse_var(&var_in_place, &var_in_place);
    check_encoded(&var_in_place, want);
    scalar_inverse(&a, &a);
    check_encoded(&a, want);
    BN_CTX_end(ctx);
}

static void check_blinded_encoding(const BIGNUM *x, const BIGNUM *n, BN_CTX *ctx) {
    uint8_t blind[3][SCALAR_BLIND_BYTES] = {{0}};
    uint8_t actual[SCALAR_BLINDED_BYTES], expected[SCALAR_BLINDED_BYTES];
    scalar value;
    BIGNUM *multiple, *wide;
    unsigned i;

    BN_CTX_start(ctx);
    multiple = BN_CTX_get(ctx);
    wide = BN_CTX_get(ctx);
    CHECK(wide != NULL);
    blind[1][sizeof(blind[1]) - 1] = 1;
    memset(blind[2], 0xff, sizeof(blind[2]));
    decode_bn(&value, x);
    for (i = 0; i < sizeof(blind) / sizeof(blind[0]); ++i) {
        ++test_case;
        scalar_encode_blinded(actual, &value, blind[i]);
        CHECK(BN_bin2bn(blind[i], sizeof(blind[i]), multiple) != NULL);
        CHECK(BN_mul(wide, multiple, n, ctx));
        CHECK(BN_add(wide, wide, x));
        CHECK(BN_bn2binpad(wide, expected, sizeof(expected)) == SCALAR_BLINDED_BYTES);
        CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
    }
    BN_CTX_end(ctx);
}

int main(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    const BIGNUM *n;
    BIGNUM *half, *x, *y;
    BIGNUM *edges[8];
    uint32_t state = UINT32_C(0xca9034a7);
    uint8_t bytes[SCALAR_BYTES];
    unsigned i, j;

    CHECK(group != NULL && ctx != NULL);
    n = EC_GROUP_get0_order(group);
    CHECK(n != NULL && BN_num_bits(n) == 521);
    BN_CTX_start(ctx);
    half = BN_CTX_get(ctx);
    x = BN_CTX_get(ctx);
    y = BN_CTX_get(ctx);
    for (i = 0; i < sizeof(edges) / sizeof(edges[0]); ++i) {
        edges[i] = BN_CTX_get(ctx);
    }
    CHECK(edges[7] != NULL);

    CHECK(BN_rshift1(half, n));
    BN_zero(edges[0]);
    CHECK(BN_one(edges[1]));
    CHECK(BN_set_bit(edges[2], 32));
    CHECK(BN_set_bit(edges[3], 256));
    CHECK(BN_copy(edges[4], half) != NULL);
    CHECK(BN_copy(edges[5], half) != NULL && BN_add_word(edges[5], 1));
    CHECK(BN_set_bit(edges[6], 520));
    CHECK(BN_copy(edges[7], n) != NULL && BN_sub_word(edges[7], 1));

    for (i = 0; i < sizeof(edges) / sizeof(edges[0]); ++i) {
        CHECK(BN_bn2binpad(edges[i], bytes, sizeof(bytes)) == SCALAR_BYTES);
        check_decoders(bytes, n, ctx);
        for (j = 0; j < sizeof(edges) / sizeof(edges[0]); ++j) {
            check_pair(edges[i], edges[j], n, half, ctx);
        }
        check_inverse(edges[i], n, ctx);
        check_blinded_encoding(edges[i], n, ctx);
    }
    /* Choose ordinary inputs whose Montgomery representatives are n-1
     * and n-2, to exercise multiplication near the internal limb bound. */
    BN_zero(x);
    CHECK(BN_set_bit(x, LIMB_COUNT * LIMB_BITS));
    CHECK(BN_mod_inverse(y, x, n, ctx) == y);
    CHECK(BN_sub(x, n, y) && BN_mod_add(y, x, x, n, ctx));
    check_pair(x, y, n, half, ctx);
    check_inverse(x, n, ctx);

    /* Carry boundaries in the wide inversion's signed radix. */
    for (i = 62; i < 521; i += 62) {
        BN_zero(x);
        CHECK(BN_set_bit(x, (int)i) && BN_sub_word(x, 1));
        check_inverse(x, n, ctx);
        CHECK(BN_add_word(x, 1) && BN_sub(y, n, x));
        check_inverse(x, n, ctx);
        check_inverse(y, n, ctx);
    }

    CHECK(BN_copy(x, n) != NULL);
    for (i = 0; i < 2; ++i) {
        CHECK(BN_bn2binpad(x, bytes, sizeof(bytes)) == SCALAR_BYTES);
        check_decoders(bytes, n, ctx);
        CHECK(BN_add_word(x, 1));
    }
    memset(bytes, 0xff, sizeof(bytes));
    check_decoders(bytes, n, ctx);

    for (i = 0; i < 10000; ++i) {
        test_random_bytes(bytes, sizeof(bytes), &state);
        check_decoders(bytes, n, ctx);
        CHECK(BN_bin2bn(bytes, sizeof(bytes), x) != NULL && BN_nnmod(x, x, n, ctx));
        test_random_bytes(bytes, sizeof(bytes), &state);
        CHECK(BN_bin2bn(bytes, sizeof(bytes), y) != NULL && BN_nnmod(y, y, n, ctx));
        check_pair(x, y, n, half, ctx);
        if (i < 128) {
            check_inverse(x, n, ctx);
        }
    }
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
    printf("%u scalar cases matched OpenSSL BIGNUM\n", test_case);
    return EXIT_SUCCESS;
}
