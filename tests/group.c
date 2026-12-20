#include "group.h"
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

static void compare(const point *actual, const EC_GROUP *group, const EC_POINT *expected, BN_CTX *ctx) {
    uint8_t actual_bytes[POINT_UNCOMPRESSED_BYTES], expected_bytes[POINT_UNCOMPRESSED_BYTES];
    fe x, y;

    if (EC_POINT_is_at_infinity(group, expected)) {
        CHECK(point_is_infinity(actual));
        CHECK(!point_to_affine(&x, &y, actual));
        CHECK(fe_is_zero(&x) && fe_is_zero(&y));
        CHECK(!point_serialize(actual_bytes, sizeof(actual_bytes), actual));
        return;
    }

    CHECK(!point_is_infinity(actual));
    CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_UNCOMPRESSED,
                             expected_bytes, sizeof(expected_bytes), ctx) == POINT_UNCOMPRESSED_BYTES);
    CHECK(point_serialize(actual_bytes, POINT_UNCOMPRESSED_BYTES, actual));
    CHECK(memcmp(actual_bytes, expected_bytes, POINT_UNCOMPRESSED_BYTES) == 0);
    CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_COMPRESSED,
                             expected_bytes, sizeof(expected_bytes), ctx) == POINT_COMPRESSED_BYTES);
    CHECK(point_serialize(actual_bytes, POINT_COMPRESSED_BYTES, actual));
    CHECK(memcmp(actual_bytes, expected_bytes, POINT_COMPRESSED_BYTES) == 0);
}

static void check_parse(point *out, const EC_GROUP *group, const EC_POINT *expected, BN_CTX *ctx) {
    uint8_t encoded[POINT_UNCOMPRESSED_BYTES];

    ++test_case;
    CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_COMPRESSED,
                             encoded, sizeof(encoded), ctx) == POINT_COMPRESSED_BYTES);
    CHECK(point_parse(out, encoded, POINT_COMPRESSED_BYTES));
    compare(out, group, expected, ctx);
    CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_UNCOMPRESSED,
                             encoded, sizeof(encoded), ctx) == POINT_UNCOMPRESSED_BYTES);
    CHECK(point_parse(out, encoded, sizeof(encoded)));
    compare(out, group, expected, ctx);
}

static void reject(point *out, const uint8_t *encoded, size_t length) {
    ++test_case;
    *out = point_generator;
    CHECK(!point_parse(out, encoded, length));
    CHECK(point_is_infinity(out));
}

static void check_invalid(void) {
    uint8_t encoded[POINT_UNCOMPRESSED_BYTES] = {0};
    point out;

    reject(&out, NULL, 0);
    reject(&out, encoded, 1);
    reject(&out, encoded, POINT_UNCOMPRESSED_BYTES);
    encoded[0] = 6;
    reject(&out, encoded, POINT_UNCOMPRESSED_BYTES);
    reject(&out, encoded, POINT_COMPRESSED_BYTES);
    encoded[0] = 4;
    reject(&out, encoded, POINT_UNCOMPRESSED_BYTES); /* (0, 0) */
    encoded[1] = 2;
    reject(&out, encoded, POINT_UNCOMPRESSED_BYTES);
    encoded[1] = 0;
    encoded[1 + FE_BYTES] = 2;
    reject(&out, encoded, POINT_UNCOMPRESSED_BYTES);

    memset(encoded + 1, 0xff, FE_BYTES);
    encoded[0] = 2;
    encoded[1] = 1;
    reject(&out, encoded, POINT_COMPRESSED_BYTES); /* x = p */
    encoded[1] = 2;
    reject(&out, encoded, POINT_COMPRESSED_BYTES);
    reject(&out, encoded, POINT_COMPRESSED_BYTES - 1);
    reject(&out, encoded, POINT_COMPRESSED_BYTES + 1);
    memset(encoded + 1, 0, FE_BYTES);
    encoded[FE_BYTES] = 3;
    reject(&out, encoded, POINT_COMPRESSED_BYTES); /* The right-hand side is a nonsquare. */
    encoded[0] = 0x5a;
    CHECK(!point_serialize(encoded, 1, &point_generator));
    CHECK(encoded[0] == 0x5a);
}

static void check_basic(const EC_GROUP *group, EC_POINT *expected, BN_CTX *ctx) {
    const EC_POINT *generator = EC_GROUP_get0_generator(group);
    const fe scale = {{17}};
    point parsed, scaled, result, negative;

    check_parse(&parsed, group, generator, ctx);
    compare(&point_generator, group, generator, ctx);

    point_add(&result, &point_generator, &point_infinity);
    compare(&result, group, generator, ctx);
    point_add(&result, &point_infinity, &point_generator);
    compare(&result, group, generator, ctx);

    CHECK(EC_POINT_set_to_infinity(group, expected));
    point_add(&result, &point_infinity, &point_infinity);
    compare(&result, group, expected, ctx);
    point_double(&result, &point_infinity);
    compare(&result, group, expected, ctx);
    point_negate(&negative, &point_generator);
    point_add(&result, &point_generator, &negative);
    compare(&result, group, expected, ctx);
    point_add(&result, &negative, &point_generator);
    compare(&result, group, expected, ctx);

    CHECK(EC_POINT_copy(expected, generator));
    CHECK(EC_POINT_invert(group, expected, ctx));
    compare(&negative, group, expected, ctx);
    check_parse(&parsed, group, expected, ctx);

    fe_mul(&scaled.x, &point_generator.x, &scale);
    fe_mul(&scaled.y, &point_generator.y, &scale);
    fe_mul(&scaled.z, &point_generator.z, &scale);
    compare(&scaled, group, generator, ctx);

    CHECK(EC_POINT_dbl(group, expected, generator, ctx));
    point_add(&result, &point_generator, &scaled);
    compare(&result, group, expected, ctx);
    point_add(&scaled, &point_generator, &scaled);
    compare(&scaled, group, expected, ctx);
    point_double(&parsed, &point_generator);
    compare(&parsed, group, expected, ctx);
    parsed = point_generator;
    point_double(&parsed, &parsed);
    compare(&parsed, group, expected, ctx);
}

static void check_mul(const EC_GROUP *group, const EC_POINT *base, const BIGNUM *k,
                       EC_POINT *expected, BN_CTX *ctx) {
    const fe scale = {{101}};
    point p, blinded;
    scalar value;
    uint8_t bytes[SCALAR_BYTES], blind[SCALAR_BLIND_BYTES];

    check_parse(&p, group, base, ctx);
    CHECK(BN_bn2binpad(k, bytes, sizeof(bytes)) == SCALAR_BYTES);
    CHECK(scalar_decode(&value, bytes));
    CHECK(EC_POINT_mul(group, expected, NULL, base, k, ctx));
    memset(blind, 0xff, sizeof(blind));
    blinded = p;
    point_mul_blinded(&blinded, &blinded, &value, &scale, blind);
    compare(&blinded, group, expected, ctx);
    point_mul(&p, &p, &value);
    compare(&p, group, expected, ctx);
}

static void check_joint(const EC_GROUP *group, const EC_POINT *base, const BIGNUM *g, const BIGNUM *k,
                        EC_POINT *expected, BN_CTX *ctx) {
    uint8_t bytes[SCALAR_BYTES];
    scalar generator_value, point_value;
    const fe scale = {{67}};
    point p, result;

    if (EC_POINT_is_at_infinity(group, base)) {
        p = point_infinity;
    } else {
        check_parse(&p, group, base, ctx);
    }
    CHECK(BN_bn2binpad(g, bytes, sizeof(bytes)) == SCALAR_BYTES);
    CHECK(scalar_decode(&generator_value, bytes));
    CHECK(BN_bn2binpad(k, bytes, sizeof(bytes)) == SCALAR_BYTES);
    CHECK(scalar_decode(&point_value, bytes));
    CHECK(EC_POINT_mul(group, expected, g, base, k, ctx));
    point_mul_double_var(&result, &generator_value, &p, &point_value);
    compare(&result, group, expected, ctx);
    point_rescale(&p, &p, &scale);
    point_mul_double_var(&p, &generator_value, &p, &point_value);
    compare(&p, group, expected, ctx);
}

static void check_blinded_windows(const EC_GROUP *group, EC_POINT *expected, BN_CTX *ctx) {
    const BIGNUM *order = EC_GROUP_get0_order(group);
    const fe scale = {{17}};
    const unsigned offsets[] = {0, 46};
    uint8_t encoded[SCALAR_BYTES], blind[SCALAR_BLIND_BYTES];
    BIGNUM *target, *multiple, *k;
    scalar value;
    point result;
    unsigned remaining, i, even;

    BN_CTX_start(ctx);
    target = BN_CTX_get(ctx);
    multiple = BN_CTX_get(ctx);
    k = BN_CTX_get(ctx);
    CHECK(k != NULL);
    /* In radix 32, n+46 has last digit 23 and its preceding
     * accumulator is congruent to 23, so that addition must double.
     * The prefix n instead adds opposites and reaches infinity.
     * Place each prefix at every window that can reach n. A trailing
     * 1 keeps the prefix when there are further windows. The two
     * parities produce the same odd digit sum before correction. */
    for (remaining = 0; remaining <= 25; ++remaining) {
        for (i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
            CHECK(BN_copy(target, order) != NULL && BN_add_word(target, offsets[i]));
            if (remaining != 0) {
                CHECK(BN_lshift(target, target, (int)(5 * remaining)) && BN_add_word(target, 1));
            }
            for (even = 0; even <= 1; ++even) {
                ++test_case;
                CHECK(BN_sub_word(target, even));
                CHECK(BN_div(multiple, k, target, order, ctx));
                CHECK(BN_bn2binpad(multiple, blind, sizeof(blind)) == SCALAR_BLIND_BYTES);
                CHECK(BN_bn2binpad(k, encoded, sizeof(encoded)) == SCALAR_BYTES);
                CHECK(scalar_decode(&value, encoded));
                CHECK(EC_POINT_mul(group, expected, k, NULL, NULL, ctx));
                result = point_generator;
                point_mul_blinded(&result, &result, &value, &scale, blind);
                compare(&result, group, expected, ctx);
            }
        }
    }
    BN_CTX_end(ctx);

    CHECK(EC_POINT_set_to_infinity(group, expected));
    result = point_infinity;
    point_mul(&result, &result, &value);
    compare(&result, group, expected, ctx);
    point_mul_blinded(&result, &result, &value, &scale, blind);
    compare(&result, group, expected, ctx);
}

static void check_generator(const EC_GROUP *group, EC_POINT *expected, BN_CTX *ctx, BIGNUM *k) {
    point fast, portable;
    scalar value;
    uint8_t bytes[SCALAR_BYTES], left[POINT_COMPRESSED_BYTES], right[POINT_COMPRESSED_BYTES];
    unsigned i;

    /* All scalar bit positions, plus zero and n-1. The latter two
     * also exercise low and high comb digits after recoding. */
    for (i = 0; i < 523; ++i) {
        ++test_case;
        BN_zero(k);
        if (i < 521) {
            CHECK(BN_set_bit(k, (int)i));
        } else if (i == 522) {
            CHECK(BN_copy(k, EC_GROUP_get0_order(group)) != NULL && BN_sub_word(k, 1));
        }
        CHECK(BN_bn2binpad(k, bytes, sizeof(bytes)) == SCALAR_BYTES);
        CHECK(scalar_decode(&value, bytes));
        CHECK(EC_POINT_mul(group, expected, k, NULL, NULL, ctx));
        point_mul_generator(&fast, &value);
        compare(&fast, group, expected, ctx);
        if (i % 32u == 0 || i == 522) {
            point_mul(&portable, &point_generator, &value);
            CHECK(point_serialize(left, sizeof(left), &fast));
            CHECK(point_serialize(right, sizeof(right), &portable));
            CHECK(memcmp(left, right, sizeof(left)) == 0);
        }
    }
}

int main(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    EC_POINT *a, *b, *expected;
    BIGNUM *number, *k, *g;
    uint8_t bytes[SCALAR_BYTES];
    uint32_t state = UINT32_C(0x7a1484d9);
    unsigned i;

    CHECK(group != NULL && ctx != NULL);
    a = EC_POINT_new(group);
    b = EC_POINT_new(group);
    expected = EC_POINT_new(group);
    CHECK(a != NULL && b != NULL && expected != NULL);
    BN_CTX_start(ctx);
    number = BN_CTX_get(ctx);
    k = BN_CTX_get(ctx);
    g = BN_CTX_get(ctx);
    CHECK(g != NULL);

    check_basic(group, expected, ctx);
    check_invalid();
    check_generator(group, expected, ctx, k);
    check_blinded_windows(group, expected, ctx);
    BN_zero(k);
    check_mul(group, EC_GROUP_get0_generator(group), k, expected, ctx);
    CHECK(BN_one(k));
    check_mul(group, EC_GROUP_get0_generator(group), k, expected, ctx);
    check_joint(group, EC_GROUP_get0_generator(group), k, k, expected, ctx);
    CHECK(EC_POINT_copy(a, EC_GROUP_get0_generator(group)));
    CHECK(EC_POINT_invert(group, a, ctx));
    check_joint(group, a, k, k, expected, ctx);
    /* The variable-base term doubles to G before the affine G is added. */
    CHECK(BN_copy(number, EC_GROUP_get0_order(group)) != NULL);
    CHECK(BN_add_word(number, 1) && BN_rshift1(number, number));
    CHECK(EC_POINT_mul(group, a, number, NULL, NULL, ctx));
    CHECK(BN_set_word(g, 2));
    check_joint(group, a, k, g, expected, ctx);
    CHECK(BN_copy(k, EC_GROUP_get0_order(group)) != NULL && BN_sub_word(k, 1));
    check_mul(group, EC_GROUP_get0_generator(group), k, expected, ctx);
    check_joint(group, EC_GROUP_get0_generator(group), k, k, expected, ctx);
    BN_zero(g);
    check_joint(group, EC_GROUP_get0_generator(group), k, g, expected, ctx);
    check_joint(group, EC_GROUP_get0_generator(group), g, g, expected, ctx);
    CHECK(EC_POINT_set_to_infinity(group, a));
    check_joint(group, a, k, k, expected, ctx);
    CHECK(BN_copy(k, BN_value_one()) != NULL && BN_lshift(k, k, 520));
    check_mul(group, EC_GROUP_get0_generator(group), k, expected, ctx);

    CHECK(EC_POINT_copy(a, EC_GROUP_get0_generator(group)));
    for (i = 0; i < 64; ++i) {
        point pa, pb;
        test_random_bytes(bytes, sizeof(bytes), &state);
        CHECK(BN_bin2bn(bytes, sizeof(bytes), number) != NULL);
        CHECK(BN_nnmod(k, number, EC_GROUP_get0_order(group), ctx));
        CHECK(EC_POINT_mul(group, b, k, NULL, NULL, ctx));
        check_parse(&pa, group, a, ctx);
        check_parse(&pb, group, b, ctx);
        CHECK(EC_POINT_add(group, expected, a, b, ctx));
        point_add(&pa, &pa, &pb);
        compare(&pa, group, expected, ctx);
        CHECK(EC_POINT_copy(a, b));
        if (i < 32) {
            check_mul(group, a, k, expected, ctx);
            test_random_bytes(bytes, sizeof(bytes), &state);
            CHECK(BN_bin2bn(bytes, sizeof(bytes), number) != NULL);
            CHECK(BN_nnmod(g, number, EC_GROUP_get0_order(group), ctx));
            check_joint(group, a, g, k, expected, ctx);
        }
    }

    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    EC_POINT_free(a);
    EC_POINT_free(b);
    EC_POINT_free(expected);
    EC_GROUP_free(group);
    printf("%u P-521 point encoding checks passed, including OpenSSL differential checks\n", test_case);
    return EXIT_SUCCESS;
}
