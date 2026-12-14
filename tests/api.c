#include "secp521r1.h"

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

static int all_zero(const uint8_t *value, size_t length) {
    size_t i;

    for (i = 0; i < length; ++i) {
        if (value[i] != 0) {
            return 0;
        }
    }
    return 1;
}

static void expect_key(const secp521r1_pubkey *key, const EC_GROUP *group, unsigned long value) {
    EC_POINT *p = EC_POINT_new(group);
    BIGNUM *k = BN_new();
    uint8_t actual[SECP521R1_UNCOMPRESSED_BYTES], expected[SECP521R1_UNCOMPRESSED_BYTES];
    size_t length;

    CHECK(p != NULL && k != NULL);
    CHECK(BN_set_word(k, value));
    CHECK(EC_POINT_mul(group, p, k, NULL, NULL, NULL));
    length = sizeof(actual);
    CHECK(secp521r1_ec_pubkey_serialize(actual, &length, key, SECP521R1_EC_UNCOMPRESSED));
    CHECK(length == SECP521R1_UNCOMPRESSED_BYTES);
    CHECK(EC_POINT_point2oct(group, p, POINT_CONVERSION_UNCOMPRESSED, expected, sizeof(expected), NULL) == length);
    CHECK(memcmp(actual, expected, length) == 0);

    length = sizeof(actual);
    CHECK(secp521r1_ec_pubkey_serialize(actual, &length, key, SECP521R1_EC_COMPRESSED));
    CHECK(length == SECP521R1_COMPRESSED_BYTES);
    CHECK(EC_POINT_point2oct(group, p, POINT_CONVERSION_COMPRESSED, expected, sizeof(expected), NULL) == length);
    CHECK(memcmp(actual, expected, length) == 0);
    EC_POINT_free(p);
    BN_free(k);
}

static void check_keys(const EC_GROUP *group) {
    uint8_t one[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t three[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t zero[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t high[SECP521R1_SECKEY_BYTES], order[SECP521R1_SECKEY_BYTES], buf[SECP521R1_SECKEY_BYTES];
    secp521r1_pubkey p, q, copy;
    const secp521r1_pubkey *list[2] = {&p, &q};

    one[sizeof(one) - 1] = 1;
    three[sizeof(three) - 1] = 3;
    CHECK(BN_bn2binpad(EC_GROUP_get0_order(group), order, sizeof(order)) == SECP521R1_SECKEY_BYTES);
    memcpy(high, order, sizeof(high));
    --high[sizeof(high) - 1];

    CHECK(secp521r1_ec_seckey_verify(high));
    CHECK(secp521r1_ec_seckey_verify(one));
    CHECK(!secp521r1_ec_seckey_verify(zero));
    CHECK(!secp521r1_ec_seckey_verify(order));
    CHECK(!secp521r1_ec_seckey_verify(NULL));
    CHECK(!secp521r1_ec_seckey_negate(NULL));
    CHECK(!secp521r1_ec_seckey_tweak_add(NULL, one));

    memcpy(buf, one, sizeof(buf));
    CHECK(secp521r1_ec_seckey_negate(buf));
    CHECK(memcmp(buf, high, sizeof(buf)) == 0);
    CHECK(secp521r1_ec_seckey_negate(buf));
    CHECK(memcmp(buf, one, sizeof(buf)) == 0);
    CHECK(secp521r1_ec_seckey_tweak_add(buf, buf));
    CHECK(buf[sizeof(buf) - 1] == 2);
    CHECK(secp521r1_ec_seckey_tweak_mul(buf, three));
    CHECK(buf[sizeof(buf) - 1] == 6);
    CHECK(secp521r1_ec_seckey_tweak_add(buf, zero));
    CHECK(buf[sizeof(buf) - 1] == 6);
    CHECK(!secp521r1_ec_seckey_tweak_mul(buf, zero));
    CHECK(all_zero(buf, sizeof(buf)));
    CHECK(!secp521r1_ec_seckey_tweak_add(buf, one));
    CHECK(all_zero(buf, sizeof(buf)));

    memcpy(buf, high, sizeof(buf));
    CHECK(!secp521r1_ec_seckey_tweak_add(buf, one));
    CHECK(all_zero(buf, sizeof(buf)));
    memcpy(buf, one, sizeof(buf));
    CHECK(!secp521r1_ec_seckey_tweak_add(buf, order));
    CHECK(all_zero(buf, sizeof(buf)));
    memcpy(buf, one, sizeof(buf));
    CHECK(!secp521r1_ec_seckey_tweak_mul(buf, NULL));
    CHECK(all_zero(buf, sizeof(buf)));
    memcpy(buf, order, sizeof(buf));
    CHECK(!secp521r1_ec_seckey_negate(buf));
    CHECK(all_zero(buf, sizeof(buf)));

    CHECK(!secp521r1_ec_pubkey_create(NULL, one));
    memset(&p, 0xff, sizeof(p));
    CHECK(!secp521r1_ec_pubkey_create(&p, NULL));
    CHECK(all_zero(p.data, sizeof(p.data)));
    memset(&p, 0xff, sizeof(p));
    CHECK(!secp521r1_ec_pubkey_create(&p, order));
    CHECK(all_zero(p.data, sizeof(p.data)));
    CHECK(secp521r1_ec_pubkey_create(&p, one));
    expect_key(&p, group, 1);
    copy = p;
    CHECK(secp521r1_ec_pubkey_create(&q, three));
    expect_key(&q, group, 3);
    CHECK(secp521r1_ec_pubkey_combine(&p, list, 2));
    expect_key(&p, group, 4);
    CHECK(secp521r1_ec_pubkey_tweak_add(&p, three));
    expect_key(&p, group, 7);
    CHECK(secp521r1_ec_pubkey_tweak_mul(&p, three));
    expect_key(&p, group, 21);
    CHECK(secp521r1_ec_pubkey_tweak_add(&p, zero));
    expect_key(&p, group, 21);
    CHECK(!secp521r1_ec_pubkey_tweak_mul(&p, zero));
    CHECK(all_zero(p.data, sizeof(p.data)));

    p = copy;
    q = copy;
    CHECK(secp521r1_ec_pubkey_negate(&q));
    CHECK(!secp521r1_ec_pubkey_combine(&p, list, 2));
    CHECK(all_zero(p.data, sizeof(p.data)));
    CHECK(!secp521r1_ec_pubkey_negate(&p));
    CHECK(!secp521r1_ec_pubkey_negate(NULL));
    CHECK(!secp521r1_ec_pubkey_combine(&p, list, 2));
    CHECK(!secp521r1_ec_pubkey_combine(&p, list, 0));
    CHECK(!secp521r1_ec_pubkey_combine(&p, NULL, 0));
    CHECK(!secp521r1_ec_pubkey_combine(NULL, list, 1));

    p = copy;
    CHECK(!secp521r1_ec_pubkey_tweak_add(&p, high));
    CHECK(all_zero(p.data, sizeof(p.data)));
    p = copy;
    CHECK(!secp521r1_ec_pubkey_tweak_mul(&p, order));
    CHECK(all_zero(p.data, sizeof(p.data)));
    CHECK(!secp521r1_ec_pubkey_tweak_add(&p, one));
    CHECK(!secp521r1_ec_pubkey_tweak_add(&p, NULL));
    CHECK(!secp521r1_ec_pubkey_tweak_add(NULL, one));
}

static void check_encoding_and_agreement(const EC_GROUP *group) {
    uint8_t a[SECP521R1_SECKEY_BYTES] = {0}, b[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t left[SECP521R1_ECDH_BYTES], right[SECP521R1_ECDH_BYTES];
    uint8_t encoded[SECP521R1_UNCOMPRESSED_BYTES];
    secp521r1_pubkey p, q, parsed;
    size_t length;

    a[sizeof(a) - 1] = 2;
    b[sizeof(b) - 1] = 5;
    CHECK(secp521r1_ec_pubkey_create(&p, a));
    CHECK(secp521r1_ec_pubkey_create(&q, b));
    length = sizeof(encoded);
    CHECK(secp521r1_ec_pubkey_serialize(encoded, &length, &q, SECP521R1_EC_COMPRESSED));
    CHECK(secp521r1_ec_pubkey_parse(&parsed, encoded, length));
    expect_key(&parsed, group, 5);

    CHECK(secp521r1_ecdh_raw(left, &parsed, a));
    CHECK(secp521r1_ecdh_raw(right, &p, b));
    CHECK(memcmp(left, right, sizeof(left)) == 0);
    CHECK(secp521r1_ecdh_raw(a, &parsed, a));
    CHECK(memcmp(left, a, sizeof(left)) == 0);

    length = SECP521R1_COMPRESSED_BYTES - 1;
    encoded[0] = 0x79;
    CHECK(!secp521r1_ec_pubkey_serialize(encoded, &length, &q, SECP521R1_EC_COMPRESSED));
    CHECK(length == 0 && encoded[0] == 0x79);
    CHECK(!secp521r1_ec_pubkey_serialize(encoded, NULL, &q, SECP521R1_EC_COMPRESSED));
    length = sizeof(encoded);
    CHECK(!secp521r1_ec_pubkey_serialize(encoded, &length, &q, (secp521r1_encoding)2));
    length = sizeof(encoded);
    CHECK(!secp521r1_ec_pubkey_serialize(NULL, &length, &q, SECP521R1_EC_COMPRESSED));
    length = sizeof(encoded);
    CHECK(!secp521r1_ec_pubkey_serialize(encoded, &length, NULL, SECP521R1_EC_UNCOMPRESSED));
    CHECK(!secp521r1_ec_pubkey_parse(NULL, encoded, sizeof(encoded)));
    CHECK(!secp521r1_ec_pubkey_parse(&parsed, NULL, sizeof(encoded)));
    CHECK(!secp521r1_ec_pubkey_parse(&parsed, encoded, sizeof(encoded)));
    CHECK(all_zero(parsed.data, sizeof(parsed.data)));

    CHECK(!secp521r1_ecdh_raw(NULL, &q, b));
    CHECK(!secp521r1_ecdh_raw(left, &q, NULL));
    CHECK(all_zero(left, sizeof(left)));
    memset(left, 0xff, sizeof(left));
    CHECK(!secp521r1_ecdh_raw(left, &parsed, b));
    CHECK(all_zero(left, sizeof(left)));
    memset(b, 0, sizeof(b));
    memset(left, 0xff, sizeof(left));
    CHECK(!secp521r1_ecdh_raw(left, &q, b));
    CHECK(all_zero(left, sizeof(left)));
}

static int capture_coordinates(uint8_t *out, size_t out_len, const uint8_t *x,
                               const uint8_t *y, void *data) {
    unsigned *calls = data;

    CHECK(out_len == 2 * SECP521R1_ECDH_BYTES);
    ++*calls;
    memcpy(out, x, SECP521R1_ECDH_BYTES);
    memcpy(out + SECP521R1_ECDH_BYTES, y, SECP521R1_ECDH_BYTES);
    return 1;
}

static int reject_coordinates(uint8_t *out, size_t out_len, const uint8_t *x,
                               const uint8_t *y, void *data) {
    const int *status = data;

    memset(out, x[0] ^ y[0] ^ 0xff, out_len / 2);
    return *status;
}

static void check_ecdh_derivation(const EC_GROUP *group) {
    uint8_t a[SECP521R1_SECKEY_BYTES] = {0}, b[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t output[2 * SECP521R1_ECDH_BYTES], expected[SECP521R1_UNCOMPRESSED_BYTES];
    secp521r1_pubkey p, q, invalid = {{0}};
    EC_POINT *shared = EC_POINT_new(group);
    BIGNUM *product = BN_new();
    unsigned calls = 0;
    int status;

    a[sizeof(a) - 1] = 2;
    b[sizeof(b) - 1] = 5;
    CHECK(secp521r1_ec_pubkey_create(&p, a) && secp521r1_ec_pubkey_create(&q, b));
    CHECK(shared != NULL && product != NULL && BN_set_word(product, 10));
    CHECK(EC_POINT_mul(group, shared, product, NULL, NULL, NULL));
    CHECK(EC_POINT_point2oct(group, shared, POINT_CONVERSION_UNCOMPRESSED,
                             expected, sizeof(expected), NULL) == sizeof(expected));
    CHECK(secp521r1_ecdh_derive(output, sizeof(output), &q, a, capture_coordinates, &calls));
    CHECK(memcmp(output, expected + 1, sizeof(output)) == 0);

    /* The output can replace the input scalar after it has been consumed. */
    memcpy(output, b, sizeof(b));
    CHECK(secp521r1_ecdh_derive(output, sizeof(output), &p, output, capture_coordinates, &calls));
    CHECK(memcmp(output, expected + 1, sizeof(output)) == 0 && calls == 2);

    CHECK(!secp521r1_ecdh_derive(NULL, sizeof(output), &q, a, capture_coordinates, &calls));
    CHECK(!secp521r1_ecdh_derive(output, 0, &q, a, capture_coordinates, &calls));
    CHECK(memcmp(output, expected + 1, sizeof(output)) == 0);
    CHECK(!secp521r1_ecdh_derive(output, sizeof(output), &q, a, NULL, NULL));
    CHECK(all_zero(output, sizeof(output)));
    CHECK(!secp521r1_ecdh_derive(output, sizeof(output), &invalid, a, capture_coordinates, &calls));
    CHECK(!secp521r1_ecdh_derive(output, sizeof(output), &q, NULL, capture_coordinates, &calls));
    CHECK(calls == 2);

    memset(b, 0, sizeof(b));
    CHECK(!secp521r1_ecdh_derive(output, sizeof(output), &q, b, capture_coordinates, &calls));
    CHECK(all_zero(output, sizeof(output)) && calls == 3);
    memset(b, 0xff, sizeof(b));
    CHECK(!secp521r1_ecdh_derive(output, sizeof(output), &q, b, capture_coordinates, &calls));
    CHECK(all_zero(output, sizeof(output)) && calls == 4);

    for (status = 0; status <= 2; status += 2) {
        memset(output, 0xff, sizeof(output));
        CHECK(!secp521r1_ecdh_derive(output, 17, &q, a, reject_coordinates, &status));
        CHECK(all_zero(output, 17) && output[17] == 0xff);
    }

    BN_free(product);
    EC_POINT_free(shared);
}

int main(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);

    CHECK(group != NULL);
    check_keys(group);
    check_encoding_and_agreement(group);
    check_ecdh_derivation(group);
    EC_GROUP_free(group);
    return EXIT_SUCCESS;
}
