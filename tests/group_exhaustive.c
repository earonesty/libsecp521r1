/* Build the point implementation with the test curve. Including the
 * translation unit also lets us exercise mixed addition directly. */
#include "../src/group.c"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static void check_point(const point *actual, const point *affine) {
    fe x, y;

    if (point_is_infinity(affine)) {
        CHECK(point_is_infinity(actual) && fe_is_zero(&actual->x) && !fe_is_zero(&actual->y));
        return;
    }
    CHECK(!point_is_infinity(actual));
    fe_mul(&x, &affine->x, &actual->z);
    fe_mul(&y, &affine->y, &actual->z);
    CHECK(fe_equal(&x, &actual->x) && fe_equal(&y, &actual->y));
}

static void reference_group(point out[EXHAUSTIVE_ORDER]) {
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *prime = BN_new(), *a = BN_new(), *b = BN_new();
    EC_GROUP *group;
    EC_POINT *generator, *acc;
    uint8_t bytes[POINT_UNCOMPRESSED_BYTES], encoded[POINT_UNCOMPRESSED_BYTES];
    unsigned i;

    CHECK(ctx != NULL && prime != NULL && a != NULL && b != NULL);
    CHECK(BN_set_bit(prime, 521) && BN_sub_word(prime, 1));
    CHECK(BN_copy(a, prime) != NULL && BN_sub_word(a, 3));
    fe_encode(bytes, &curve_b);
    CHECK(BN_bin2bn(bytes, FE_BYTES, b) != NULL);
    group = EC_GROUP_new_curve_GFp(prime, a, b, ctx);
    CHECK(group != NULL && EC_GROUP_check_discriminant(group, ctx));
    generator = EC_POINT_new(group);
    acc = EC_POINT_new(group);
    CHECK(generator != NULL && acc != NULL);
    point_encode_affine(bytes, sizeof(bytes), &point_generator.x, &point_generator.y);
    CHECK(EC_POINT_oct2point(group, generator, bytes, sizeof(bytes), ctx));
    CHECK(EC_POINT_is_on_curve(group, generator, ctx) == 1);
    CHECK(EC_POINT_set_to_infinity(group, acc));
    out[0] = point_infinity;
    for (i = 1; i < EXHAUSTIVE_ORDER; ++i) {
        point parsed;

        CHECK(EC_POINT_add(group, acc, acc, generator, ctx));
        CHECK(EC_POINT_is_at_infinity(group, acc) == 0);
        CHECK(EC_POINT_point2oct(group, acc, POINT_CONVERSION_UNCOMPRESSED, bytes,
                                 sizeof(bytes), ctx) == POINT_UNCOMPRESSED_BYTES);
        out[i].z = point_infinity.y;
        CHECK(fe_decode(&out[i].x, bytes + 1));
        CHECK(fe_decode(&out[i].y, bytes + 1 + FE_BYTES));
        CHECK(point_parse(&parsed, bytes, POINT_UNCOMPRESSED_BYTES));
        check_point(&parsed, &out[i]);
        CHECK(EC_POINT_point2oct(group, acc, POINT_CONVERSION_COMPRESSED, bytes,
                                 sizeof(bytes), ctx) == POINT_COMPRESSED_BYTES);
        CHECK(point_parse(&parsed, bytes, POINT_COMPRESSED_BYTES));
        check_point(&parsed, &out[i]);
        CHECK(point_serialize(encoded, POINT_COMPRESSED_BYTES, &parsed));
        CHECK(memcmp(bytes, encoded, POINT_COMPRESSED_BYTES) == 0);
    }
    CHECK(EC_POINT_add(group, acc, acc, generator, ctx));
    CHECK(EC_POINT_is_at_infinity(group, acc) == 1);
    EC_POINT_free(acc);
    EC_POINT_free(generator);
    EC_GROUP_free(group);
    BN_free(b);
    BN_free(a);
    BN_free(prime);
    BN_CTX_free(ctx);
}

static void check_addition(const point subgroup[EXHAUSTIVE_ORDER]) {
    static const fe scales[] = {{{1}}, {{2}}, {{13}}, {{0xfffffff0u}}};
    point scaled[EXHAUSTIVE_ORDER][sizeof(scales) / sizeof(scales[0])];
    fe inverse_scales[sizeof(scales) / sizeof(scales[0])];
    unsigned i, j, l, r;

    for (l = 0; l < sizeof(scales) / sizeof(scales[0]); ++l) {
        fe_inverse(&inverse_scales[l], &scales[l]);
    }
    for (i = 0; i < EXHAUSTIVE_ORDER; ++i) {
        for (l = 0; l < sizeof(scales) / sizeof(scales[0]); ++l) {
            point_rescale(&scaled[i][l], &subgroup[i], &scales[l]);
        }
    }
    for (i = 0; i < EXHAUSTIVE_ORDER; ++i) {
        for (l = 0; l < sizeof(scales) / sizeof(scales[0]); ++l) {
            const point *left = &scaled[i][l];
            point result = *left;
            jacobian_point jacobian;
            jacobian_term odd[SECRET_POINT_ENTRIES];
            fe z_squared;
            unsigned entry;

            point_double(&result, &result);
            check_point(&result, &subgroup[(2 * i) % EXHAUSTIVE_ORDER]);
            jacobian_from_point(&jacobian, &z_squared, left);
            jacobian_double_window(&jacobian);
            jacobian_to_point(&result, &jacobian);
            check_point(&result, &subgroup[(i << SECRET_POINT_WIDTH) % EXHAUSTIVE_ORDER]);
            point_negate(&result, left);
            check_point(&result, &subgroup[(EXHAUSTIVE_ORDER - i) % EXHAUSTIVE_ORDER]);
            jacobian_odd_multiples(odd, left, NULL, NULL);
            for (entry = 0; entry < SECRET_POINT_ENTRIES; ++entry) {
                const unsigned multiple = (2 * entry + 1) * i;

                jacobian_to_point(&result, &odd[entry].base.p);
                check_point(&result, &subgroup[multiple % EXHAUSTIVE_ORDER]);
                jacobian_to_point(&result, &odd[entry].twice);
                check_point(&result, &subgroup[(2 * multiple) % EXHAUSTIVE_ORDER]);
            }
            for (j = 0; j < EXHAUSTIVE_ORDER; ++j) {
                const point *expected = &subgroup[(i + j) % EXHAUSTIVE_ORDER];

                for (r = 0; r < sizeof(scales) / sizeof(scales[0]); ++r) {
                    const point *right = &scaled[j][r];
                    jacobian_term term;

                    result = *left;
                    point_add(&result, &result, right);
                    check_point(&result, expected);
                    result = *right;
                    point_add(&result, left, &result);
                    check_point(&result, expected);
                    jacobian_from_point(&jacobian, &z_squared, left);
                    jacobian_fill(&term, right);
                    jacobian_add_term(&jacobian, &jacobian, &term, NULL);
                    jacobian_to_point(&result, &jacobian);
                    check_point(&result, expected);
                    jacobian_from_point(&jacobian, &z_squared, left);
                    jacobian_sign(&term, 1, 1);
                    jacobian_add_term(&jacobian, &jacobian, &term, NULL);
                    jacobian_to_point(&result, &jacobian);
                    check_point(&result, &subgroup[(i + EXHAUSTIVE_ORDER - j) % EXHAUSTIVE_ORDER]);

                    /* The right point's Z can serve as a shared denominator.
                     * Test the effective-affine addition with each sign,
                     * including the masked equality and infinity cases. */
                    jacobian_from_point(&jacobian, &z_squared, left);
                    jacobian_add_term(&jacobian, &jacobian, &term, &inverse_scales[r]);
                    jacobian_to_point(&result, &jacobian);
                    check_point(&result, &subgroup[(i + EXHAUSTIVE_ORDER - j) % EXHAUSTIVE_ORDER]);
                    jacobian_from_point(&jacobian, &z_squared, left);
                    jacobian_sign(&term, 1, 1);
                    jacobian_add_term(&jacobian, &jacobian, &term, &inverse_scales[r]);
                    jacobian_to_point(&result, &jacobian);
                    check_point(&result, expected);
                }
                if (j != 0) {
                    const generator_affine right = {subgroup[j].x, subgroup[j].y};

                    result = *left;
                    point_add_affine(&result, &result, &right);
                    check_point(&result, expected);
                }
            }
        }
    }
}

static void check_multiplication(const point subgroup[EXHAUSTIVE_ORDER]) {
    /* The scalar layer still uses the P-521 order. A multiple of seven
     * as the blinding factor preserves results in the test subgroup. */
    static const uint8_t blind[SCALAR_BLIND_BYTES] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfcu
    };
    const fe scale = {{101}};
    scalar k[EXHAUSTIVE_ORDER];
    unsigned i, j, g;

    for (i = 0; i < EXHAUSTIVE_ORDER; ++i) {
        uint8_t encoded[SCALAR_BYTES] = {0};
        point result;

        encoded[SCALAR_BYTES - 1] = (uint8_t)i;
        CHECK(scalar_decode(&k[i], encoded));
        point_mul_generator_scaled(&result, &k[i], &scale);
        check_point(&result, &subgroup[i]);
    }
    for (i = 0; i < EXHAUSTIVE_ORDER; ++i) {
        point base;

        point_rescale(&base, &subgroup[i], &scale);
        for (j = 0; j < EXHAUSTIVE_ORDER; ++j) {
            const point *expected = &subgroup[(i * j) % EXHAUSTIVE_ORDER];
            point result = base;

            point_mul(&result, &result, &k[j]);
            check_point(&result, expected);
            point_mul_blinded(&result, &base, &k[j], &scale, blind);
            check_point(&result, expected);
            for (g = 0; g < EXHAUSTIVE_ORDER; ++g) {
                point_mul_double_var(&result, &k[g], &base, &k[j]);
                check_point(&result, &subgroup[(i * j + g) % EXHAUSTIVE_ORDER]);
            }
        }
    }
}

int main(void) {
    point subgroup[EXHAUSTIVE_ORDER];

    reference_group(subgroup);
    check_addition(subgroup);
    check_multiplication(subgroup);
    return EXIT_SUCCESS;
}
