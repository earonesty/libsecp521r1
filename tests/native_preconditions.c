/* Check the production recoder and odd-multiple table against exact integer
 * bounds and an independent P-521 group implementation. */
#include "../src/group.c"
#include "../src/x86_64/field_words.h"

#include <limits.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

/* Exhaust the two adjacent input bytes and every possible bit offset.
 * The per-row check below establishes that these byte reads are in bounds. */
static void check_window_reader(void) {
    uint32_t word;
    unsigned bit;
    const unsigned mask = (1u << SECRET_POINT_WIDTH) - 1;

    for (word = 0; word <= UINT16_MAX; ++word) {
        const uint8_t encoded[2] = {(uint8_t)(word >> 8), (uint8_t)word};
        for (bit = 0; bit < 8; ++bit) {
            CHECK(secret_point_window(encoded, sizeof(encoded), bit) == ((word >> bit) & mask));
        }
    }
}

/* The window reader can depend on only these SECRET_POINT_WIDTH bits.
 * Enumerate every value consistent with the encoding's bit-length bound,
 * including the partially filled first window. */
static void digit_bounds(unsigned length, unsigned bits, unsigned row,
                         uint32_t first, int *minimum, int *maximum) {
    const unsigned offset = (row - 1) * SECRET_POINT_WIDTH + 1;
    const unsigned bound = 1u << SECRET_POINT_WIDTH;
    unsigned value, bit;

    CHECK(offset + SECRET_POINT_WIDTH <= 8u * length);
    *minimum = INT_MAX;
    *maximum = INT_MIN;
    for (value = 0; value < bound; ++value) {
        uint8_t encoded[SCALAR_BLINDED_BYTES] = {0};
        uint32_t index, negate;
        int digit;
        for (bit = 0; bit < SECRET_POINT_WIDTH; ++bit) {
            const unsigned position = offset + bit;
            if (((value >> bit) & 1u) == 0) {
                continue;
            }
            if (position >= bits) {
                break;
            }
            encoded[length - 1 - position / 8] |= (uint8_t)(1u << (position % 8));
        }
        if (bit != SECRET_POINT_WIDTH) {
            continue;
        }

        index = secret_point_index(encoded, length, row, first, &negate);
        CHECK(index < SECRET_POINT_ENTRIES && negate <= 1);
        digit = (int)(2 * index + 1);
        if (negate) {
            digit = -digit;
        }
        CHECK(digit == (int)(2 * (value | (first << (SECRET_POINT_WIDTH - 1)))) -
                       (int)(bound - 1));
        if (digit < *minimum) {
            *minimum = digit;
        }
        if (digit > *maximum) {
            *maximum = digit;
        }
    }
    CHECK(*minimum <= *maximum);
}

static void add_digit(BIGNUM *number, int digit) {
    if (digit > 0) {
        CHECK(BN_add_word(number, (BN_ULONG)digit));
    } else {
        CHECK(BN_sub_word(number, (BN_ULONG)(-digit)));
    }
}

/* The recoder's signed digits have the same weights as the bits of floor(k/2).
 * The forced high bit adds 2^(width*windows); the -31 term in each digit
 * subtracts 2^(width*windows)-1. The signed sum is k+1-(k&1), and the
 * parity correction in point_mul_encoded supplies the missing -P. */
static void check_reconstruction(unsigned length, unsigned bits, unsigned windows) {
    BIGNUM *constant = BN_new();
    unsigned row, consumed = 1;
    int low, high;

    CHECK(constant != NULL);
    BN_zero(constant);
    for (row = 1; row <= windows; ++row) {
        const unsigned offset = (row - 1) * SECRET_POINT_WIDTH + 1;
        const uint32_t first = (uint32_t)(row == windows);
        const unsigned first_mask = first << (SECRET_POINT_WIDTH - 1);
        const unsigned bound = 1u << SECRET_POINT_WIDTH;
        unsigned bit;
        uint8_t zero[SCALAR_BLINDED_BYTES] = {0};
        uint32_t index, negate;
        int digit;
        BIGNUM *contribution = BN_new();

        CHECK(contribution != NULL);
        digit_bounds(length, bits, row, first, &low, &high);
        CHECK(low <= high);
        CHECK(offset == consumed);
        for (bit = 0; bit < SECRET_POINT_WIDTH && offset + bit < bits; ++bit) {
            /* Every encoded bit above bit zero contributes its original
             * weight: 2*2^bit * 2^((row-1)*width). */
            CHECK((first_mask & (1u << bit)) == 0);
            CHECK(1 + bit + (row - 1) * SECRET_POINT_WIDTH == consumed);
            ++consumed;
        }

        index = secret_point_index(zero, length, row, first, &negate);
        digit = (int)(2 * index + 1);
        if (negate) {
            digit = -digit;
        }
        CHECK(digit == (int)(2 * first_mask) - (int)(bound - 1));
        CHECK(BN_set_word(contribution, (BN_ULONG)(digit < 0 ? -digit : digit)));
        CHECK(BN_lshift(contribution, contribution, (int)((row - 1) * SECRET_POINT_WIDTH)));
        if (digit < 0) {
            CHECK(BN_sub(constant, constant, contribution));
        } else {
            CHECK(BN_add(constant, constant, contribution));
        }
        BN_free(contribution);
    }
    CHECK(consumed == bits && BN_is_one(constant));
    BN_free(constant);
}

static void check_schedule(const BIGNUM *order, unsigned length) {
    const unsigned bits = 8u * length - 7u;
    const unsigned windows = (bits + SECRET_POINT_WIDTH - 1) / SECRET_POINT_WIDTH;
    const unsigned checked_windows = secret_point_checked_windows(bits);
    const unsigned max_digit = (1u << SECRET_POINT_WIDTH) - 1;
    BIGNUM *minimum = BN_new(), *maximum = BN_new();
    BIGNUM *limit = BN_dup(order);
    unsigned row;
    int low, high;

    CHECK(minimum && maximum && limit);
    CHECK(BN_sub_word(limit, max_digit));
    CHECK(checked_windows > 0 && checked_windows < windows);

    digit_bounds(length, bits, windows, 1, &low, &high);
    CHECK(low > 0);
    CHECK(BN_set_word(minimum, (BN_ULONG)low));
    CHECK(BN_set_word(maximum, (BN_ULONG)high));
    CHECK(BN_cmp(maximum, order) < 0);
    check_reconstruction(length, bits, windows);

    /* Treat successive window choices as independent, a conservative
     * superset of all supported scalars. A finite base has order n.
     * Each positive prefix below n represents a finite point; doubling
     * up to A preserves this once A < n. Then A is a multiple of 32,
     * strictly greater than |d| and strictly below n-|d|. Thus neither
     * equality nor cancellation modulo n can occur in the mixed add. */
    for (row = windows - 1; row > checked_windows; --row) {
        CHECK(BN_lshift(minimum, minimum, SECRET_POINT_WIDTH));
        CHECK(BN_lshift(maximum, maximum, SECRET_POINT_WIDTH));
        CHECK(BN_num_bits(minimum) > SECRET_POINT_WIDTH);
        CHECK(BN_cmp(maximum, limit) < 0);

        digit_bounds(length, bits, row, 0, &low, &high);
        CHECK(low >= -(int)max_digit && high <= (int)max_digit);
        add_digit(minimum, low);
        add_digit(maximum, high);
        CHECK(!BN_is_negative(minimum) && !BN_is_zero(minimum));
        CHECK(BN_cmp(maximum, order) < 0);
    }

    printf("%u-bit scalar: %u incomplete mixed-add windows checked; %u late windows retain exception handling\n",
           bits, windows - 1 - checked_windows, checked_windows);
    BN_free(minimum);
    BN_free(maximum);
    BN_free(limit);
}

/* Convert the actual native word representation back into an independent
 * integer, and check canonicality and round-trip through native_unpack. */
static BIGNUM *native_integer(const fe *value, const BIGNUM *prime) {
    uint64_t words[NATIVE_FE_WORDS];
    uint8_t bytes[NATIVE_FE_WORDS * sizeof(uint64_t)];
    BIGNUM *number;
    fe restored;
    unsigned i, j;

    native_pack(words, value);
    for (i = 0; i < NATIVE_FE_WORDS; ++i) {
        for (j = 0; j < 8; ++j) {
            bytes[8 * i + j] = (uint8_t)(words[i] >> (8 * j));
        }
    }
    number = BN_lebin2bn(bytes, (int)sizeof(bytes), NULL);
    CHECK(number && BN_cmp(number, prime) < 0);
    native_unpack(&restored, words);
    CHECK(fe_equal(&restored, value));
    return number;
}

/* Independently interpret Jacobian coordinates as X/Z², Y/Z³. A
 * direct comparison with OpenSSL prevents a shared coordinate conversion
 * error from validating the table. Also exercise the production reverse
 * conversion as a separate check. */
static void check_table_point(const EC_GROUP *group, const EC_POINT *expected,
                              const jacobian_point *actual, BN_CTX *ctx) {
    const BIGNUM *prime = EC_GROUP_get0_field(group);
    BIGNUM *x = native_integer(&actual->x, prime);
    BIGNUM *y = native_integer(&actual->y, prime);
    BIGNUM *z = native_integer(&actual->z, prime);
    BIGNUM *inverse = BN_mod_inverse(NULL, z, prime, ctx);
    EC_POINT *point_result = EC_POINT_new(group);
    uint8_t expected_bytes[POINT_COMPRESSED_BYTES], actual_bytes[POINT_COMPRESSED_BYTES];
    point homogeneous;
    unsigned i;

    CHECK(inverse && point_result);
    for (i = 0; i < 2; ++i) {
        CHECK(BN_mod_mul(x, x, inverse, prime, ctx));
        CHECK(BN_mod_mul(y, y, inverse, prime, ctx));
    }
    CHECK(BN_mod_mul(y, y, inverse, prime, ctx));
    CHECK(EC_POINT_set_affine_coordinates(group, point_result, x, y, ctx));
    CHECK(EC_POINT_cmp(group, point_result, expected, ctx) == 0);
    jacobian_to_point(&homogeneous, actual);
    CHECK(point_serialize(actual_bytes, sizeof(actual_bytes), &homogeneous));
    CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_COMPRESSED,
                            expected_bytes, sizeof(expected_bytes), ctx) == sizeof(expected_bytes));
    CHECK(memcmp(actual_bytes, expected_bytes, sizeof(actual_bytes)) == 0);
    EC_POINT_free(point_result);
    BN_free(inverse);
    BN_free(z);
    BN_free(y);
    BN_free(x);
}

static void check_odd_table(const EC_GROUP *group, unsigned multiple, const fe *scale_value,
                            BN_CTX *ctx) {
    EC_POINT *base = EC_POINT_new(group), *expected = EC_POINT_new(group), *twice = EC_POINT_new(group);
    BIGNUM *coefficient = BN_new();
    point p;
    uint8_t encoded[POINT_COMPRESSED_BYTES];
    jacobian_window table[SECRET_POINT_ENTRIES];
    fe common_z, inverse_z, product, one = {{1}};
    unsigned i;

    CHECK(base && expected && twice && coefficient);
    CHECK(BN_set_word(coefficient, multiple));
    CHECK(EC_POINT_mul(group, base, coefficient, NULL, NULL, ctx));
    CHECK(EC_POINT_point2oct(group, base, POINT_CONVERSION_COMPRESSED,
                            encoded, sizeof(encoded), ctx) == sizeof(encoded));
    CHECK(point_parse(&p, encoded, sizeof(encoded)));
    point_rescale(&p, &p, scale_value);
    jacobian_odd_multiples(table, &p, &common_z, &inverse_z);
    CHECK(!fe_is_zero(&common_z));
    fe_mul(&product, &common_z, &inverse_z);
    CHECK(fe_equal(&product, &one));
    for (i = 0; i < SECRET_POINT_ENTRIES; ++i) {
        jacobian_term selected;
        unsigned negate;
        CHECK(BN_set_word(coefficient, 2 * i + 1));
        CHECK(EC_POINT_mul(group, expected, NULL, base, coefficient, ctx));
        CHECK(EC_POINT_dbl(group, twice, expected, ctx));

        for (negate = 0; negate <= 1; ++negate) {
            jacobian_select_table(&selected, table, &common_z, i, 1);
            jacobian_sign(&selected, negate, 1);
            check_table_point(group, expected, &selected.base.p, ctx);
            check_table_point(group, twice, &selected.twice, ctx);
            CHECK(EC_POINT_invert(group, expected, ctx));
            CHECK(EC_POINT_invert(group, twice, ctx));
        }
    }

    BN_free(coefficient);
    EC_POINT_free(twice);
    EC_POINT_free(expected);
    EC_POINT_free(base);
}

int main(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BIGNUM *order = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    const fe scales[] = {{{1}}, {{7}}};
    fe minus_one;
    unsigned i;

    CHECK(group && order && ctx && EC_GROUP_get_order(group, order, NULL));
    check_window_reader();
    CHECK(BN_num_bits(order) == 8 * SCALAR_BYTES - 7);
    /* For a < n and 128-bit blind b, a + b*n < n*2^128 < 2^649. */
    check_schedule(order, SCALAR_BYTES);
    check_schedule(order, SCALAR_BLINDED_BYTES);
    fe_negate(&minus_one, &scales[0]);
    for (i = 0; i < sizeof(scales) / sizeof(scales[0]); ++i) {
        check_odd_table(group, 1, &scales[i], ctx);
        check_odd_table(group, 7, &scales[i], ctx);
    }
    check_odd_table(group, 7, &minus_one, ctx);
    BN_CTX_free(ctx);
    BN_free(order);
    EC_GROUP_free(group);
    return 0;
}
