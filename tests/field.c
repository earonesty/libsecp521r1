#include "field.h"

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

static void check_pair(const BIGNUM *x, const BIGNUM *y, const BIGNUM *prime, BN_CTX *ctx) {
    fe a, b, result;
    BIGNUM *want;

    ++test_case;
    BN_CTX_start(ctx);
    want = BN_CTX_get(ctx);
    CHECK(want != NULL);
    decode_bn(&a, x);
    decode_bn(&b, y);

    CHECK(BN_mod_add(want, x, y, prime, ctx));
    fe_add(&result, &a, &b);
    check_encoded(&result, want);
    result = a;
    fe_add(&result, &result, &b);
    check_encoded(&result, want);
    result = b;
    fe_add(&result, &a, &result);
    check_encoded(&result, want);

    CHECK(BN_mod_mul(want, x, y, prime, ctx));
    fe_mul(&result, &a, &b);
    check_encoded(&result, want);
    result = a;
    fe_mul(&result, &result, &b);
    check_encoded(&result, want);
    result = b;
    fe_mul(&result, &a, &result);
    check_encoded(&result, want);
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
    unsigned i;

    /* Test-only xorshift32 with a fixed seed for replay across platforms. */
    for (i = 0; i < FE_BYTES; ++i) {
        *state ^= *state << 13;
        *state ^= *state >> 17;
        *state ^= *state << 5;
        bytes[i] = (uint8_t)*state;
    }
    bytes[0] &= 1;
    CHECK(BN_bin2bn(bytes, sizeof(bytes), value) != NULL);
    CHECK(BN_nnmod(value, value, prime, ctx));
}

int main(void) {
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *prime, *x, *y;
    BIGNUM *edges[9];
    const int bit_positions[] = {0, 31, 32, 255, 256, 519, 520};
    uint32_t state = UINT32_C(0x12678abc);
    unsigned i, j;

    CHECK(ctx != NULL);
    BN_CTX_start(ctx);
    prime = BN_CTX_get(ctx);
    x = BN_CTX_get(ctx);
    y = BN_CTX_get(ctx);
    for (i = 0; i < sizeof(edges) / sizeof(edges[0]); ++i) {
        edges[i] = BN_CTX_get(ctx);
    }
    CHECK(edges[8] != NULL);

    CHECK(BN_set_bit(prime, 521));
    CHECK(BN_sub_word(prime, 1));
    BN_zero(edges[0]);
    for (i = 0; i < sizeof(bit_positions) / sizeof(bit_positions[0]); ++i) {
        CHECK(BN_set_bit(edges[i + 1], bit_positions[i]));
    }
    CHECK(BN_copy(edges[8], prime) != NULL);
    CHECK(BN_sub_word(edges[8], 1));

    check_rejection(prime, edges[0]);
    CHECK(BN_copy(x, prime) != NULL);
    CHECK(BN_add_word(x, 1));
    check_rejection(x, edges[0]);
    CHECK(BN_set_bit(x, 527));
    check_rejection(x, edges[0]);

    for (i = 0; i < sizeof(edges) / sizeof(edges[0]); ++i) {
        for (j = 0; j < sizeof(edges) / sizeof(edges[0]); ++j) {
            check_pair(edges[i], edges[j], prime, ctx);
        }
    }
    for (i = 0; i < 10000; ++i) {
        generate(x, prime, ctx, &state);
        generate(y, prime, ctx, &state);
        check_pair(x, y, prime, ctx);
    }
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    printf("%u field pairs matched OpenSSL BIGNUM\n", test_case);
    return EXIT_SUCCESS;
}
