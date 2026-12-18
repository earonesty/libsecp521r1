/* Use the production recoder and cutoff directly for the interval argument.
 * No elliptic-curve operations or private data are needed for this check. */
#include "../src/group.c"

#include <limits.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

/* The window reader can depend on only these SECRET_POINT_WIDTH bits.
 * Enumerate every value consistent with the encoding's bit-length bound,
 * including the partially filled first window. */
static void digit_bounds(unsigned length, unsigned bits, unsigned row,
                         uint32_t first, int *minimum, int *maximum) {
    const unsigned offset = (row - 1) * SECRET_POINT_WIDTH + 1;
    const unsigned bound = 1u << SECRET_POINT_WIDTH;
    unsigned value, bit;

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

int main(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BIGNUM *order = BN_new();
    CHECK(group && order && EC_GROUP_get_order(group, order, NULL));
    CHECK(BN_num_bits(order) == 8 * SCALAR_BYTES - 7);
    /* For a < n and 128-bit blind b, a + b*n < n*2^128 < 2^649. */
    check_schedule(order, SCALAR_BYTES);
    check_schedule(order, SCALAR_BLINDED_BYTES);
    BN_free(order);
    EC_GROUP_free(group);
    return 0;
}
