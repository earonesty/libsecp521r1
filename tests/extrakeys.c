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

static void check_zero(const void *memory, size_t size) {
    const uint8_t *bytes = memory;
    size_t i;

    for (i = 0; i < size; ++i) {
        CHECK(bytes[i] == 0);
    }
}

static void check_public(const secp521r1_pubkey *key, const uint8_t expected[SECP521R1_COMPRESSED_BYTES]) {
    uint8_t encoded[SECP521R1_COMPRESSED_BYTES];
    size_t length = sizeof(encoded);

    CHECK(secp521r1_ec_pubkey_serialize(encoded, &length, key, SECP521R1_EC_COMPRESSED));
    CHECK(length == sizeof(encoded) && memcmp(encoded, expected, length) == 0);
}

static void check_vectors(const secp521r1_context *context, const EC_GROUP *group, BN_CTX *ctx) {
    BIGNUM *secret = BN_new(), *normalized = BN_new(), *adjustment = BN_new();
    const BIGNUM *order = EC_GROUP_get0_order(group);
    EC_POINT *point = EC_POINT_new(group);
    uint8_t seckey[SECP521R1_SECKEY_BYTES], tweak[sizeof(seckey)], extracted[sizeof(seckey)];
    uint8_t expected[SECP521R1_COMPRESSED_BYTES], x[SECP521R1_XONLY_BYTES];
    secp521r1_pubkey full, tweaked;
    secp521r1_xonly_pubkey xonly, parsed, converted;
    secp521r1_keypair pair;
    unsigned i;

    CHECK(secret != NULL && normalized != NULL && adjustment != NULL && point != NULL && order != NULL);
    for (i = 0; i < 24; ++i) {
        int parity, opposite_parity;

        CHECK(BN_set_word(secret, i / 2 + 1));
        if (i & 1u) {
            CHECK(BN_sub(secret, order, secret));
        }
        CHECK(EC_POINT_mul(group, point, secret, NULL, NULL, ctx));
        CHECK(EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED,
                                 expected, sizeof(expected), ctx) == sizeof(expected));
        CHECK(BN_bn2binpad(secret, seckey, sizeof(seckey)) == sizeof(seckey));
        CHECK(secp521r1_keypair_create_with_context(context, &pair, seckey));
        CHECK(secp521r1_keypair_pub(&full, &pair));
        check_public(&full, expected);
        CHECK(secp521r1_keypair_sec(extracted, &pair) && memcmp(extracted, seckey, sizeof(extracted)) == 0);
        CHECK(secp521r1_keypair_xonly_pub(&xonly, &parity, &pair));
        CHECK(parity == (expected[0] & 1));
        CHECK(secp521r1_xonly_pubkey_serialize(x, &xonly));
        CHECK(memcmp(x, expected + 1, sizeof(x)) == 0);
        CHECK(secp521r1_xonly_pubkey_parse(&parsed, x));
        CHECK(secp521r1_ec_pubkey_negate(&full));
        CHECK(secp521r1_xonly_pubkey_from_pubkey(&converted, &opposite_parity, &full));
        CHECK(opposite_parity == (parity ^ 1) && !secp521r1_xonly_pubkey_cmp(&parsed, &converted));
        CHECK(!secp521r1_xonly_pubkey_cmp(&xonly, &converted));

        CHECK(BN_copy(normalized, secret) != NULL);
        if (parity) {
            CHECK(BN_sub(normalized, order, normalized));
        }
        if (i == 23) {
            CHECK(BN_copy(adjustment, order) != NULL && BN_sub_word(adjustment, 1));
        } else {
            CHECK(BN_set_word(adjustment, i * 29));
        }
        CHECK(BN_bn2binpad(adjustment, tweak, sizeof(tweak)) == sizeof(tweak));
        CHECK(BN_mod_add(normalized, normalized, adjustment, order, ctx));
        CHECK(EC_POINT_mul(group, point, normalized, NULL, NULL, ctx));
        CHECK(EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED,
                                 expected, sizeof(expected), ctx) == sizeof(expected));
        CHECK(secp521r1_xonly_pubkey_tweak_add(&tweaked, &xonly, tweak));
        check_public(&tweaked, expected);
        CHECK(secp521r1_xonly_pubkey_tweak_add_check(expected + 1, expected[0] & 1, &xonly, tweak));
        CHECK(!secp521r1_xonly_pubkey_tweak_add_check(expected + 1, (expected[0] & 1) ^ 1, &xonly, tweak));
        CHECK(!secp521r1_xonly_pubkey_tweak_add_check(expected + 1, 2, &xonly, tweak));
        CHECK(secp521r1_xonly_pubkey_from_pubkey(&converted, NULL, &tweaked));
        CHECK((secp521r1_xonly_pubkey_cmp(&xonly, &converted) < 0) == (memcmp(x, expected + 1, sizeof(x)) < 0));
        CHECK((secp521r1_xonly_pubkey_cmp(&converted, &xonly) < 0) == (memcmp(expected + 1, x, sizeof(x)) < 0));
        expected[sizeof(expected) - 1] ^= 1u;
        CHECK(!secp521r1_xonly_pubkey_tweak_add_check(expected + 1, expected[0] & 1, &xonly, tweak));
        expected[sizeof(expected) - 1] ^= 1u;
        CHECK(secp521r1_keypair_xonly_tweak_add_with_context(context, &pair, tweak));
        CHECK(secp521r1_keypair_pub(&full, &pair));
        check_public(&full, expected);
        CHECK(secp521r1_keypair_sec(extracted, &pair));
        CHECK(BN_bin2bn(extracted, sizeof(extracted), secret) != NULL && BN_cmp(secret, normalized) == 0);
    }
    secp521r1_keypair_clear(&pair);
    check_zero(&pair, sizeof(pair));
    EC_POINT_free(point);
    BN_free(adjustment);
    BN_free(normalized);
    BN_free(secret);
}

static void check_invalid(const EC_GROUP *group) {
    const BIGNUM *order = EC_GROUP_get0_order(group);
    BIGNUM *neg_one = BN_dup(order);
    uint8_t seckey[SECP521R1_SECKEY_BYTES] = {0}, tweak[sizeof(seckey)], x[SECP521R1_XONLY_BYTES];
    secp521r1_pubkey pub;
    secp521r1_keypair pair;
    secp521r1_xonly_pubkey key, other;
    int parity = 2;

    CHECK(neg_one != NULL && BN_sub_word(neg_one, 1));
    CHECK(!secp521r1_keypair_create(&pair, seckey));
    check_zero(&pair, sizeof(pair));
    CHECK(!secp521r1_keypair_sec(seckey, &pair));
    CHECK(!secp521r1_keypair_pub(&pub, &pair));
    CHECK(!secp521r1_keypair_xonly_pub(&key, &parity, &pair) && parity == 0);
    seckey[sizeof(seckey) - 1] = 1;
    CHECK(secp521r1_keypair_create(&pair, seckey));
    CHECK(secp521r1_keypair_xonly_pub(&key, NULL, &pair));
    CHECK(secp521r1_xonly_pubkey_serialize(x, &key));
    CHECK(BN_bn2binpad(neg_one, tweak, sizeof(tweak)) == sizeof(tweak));
    CHECK(!secp521r1_xonly_pubkey_tweak_add(&pub, &key, tweak));
    check_zero(&pub, sizeof(pub));
    CHECK(!secp521r1_keypair_xonly_tweak_add(&pair, tweak));
    check_zero(&pair, sizeof(pair));
    CHECK(BN_bn2binpad(order, tweak, sizeof(tweak)) == sizeof(tweak));
    CHECK(!secp521r1_xonly_pubkey_tweak_add(&pub, &key, tweak));
    CHECK(secp521r1_keypair_create(&pair, seckey));
    CHECK(!secp521r1_keypair_xonly_tweak_add(&pair, tweak));
    check_zero(&pair, sizeof(pair));
    CHECK(!secp521r1_keypair_create(&pair, tweak));
    CHECK(secp521r1_keypair_create(&pair, seckey));
    CHECK(!secp521r1_keypair_xonly_tweak_add(&pair, NULL));
    check_zero(&pair, sizeof(pair));

    memset(x, 0xff, sizeof(x));
    x[0] = 1;
    CHECK(!secp521r1_xonly_pubkey_parse(&other, x)); /* x = p */
    check_zero(&other, sizeof(other));
    memset(x, 0, sizeof(x));
    x[sizeof(x) - 1] = 3;
    CHECK(!secp521r1_xonly_pubkey_parse(&other, x)); /* nonsquare right-hand side */
    CHECK(secp521r1_xonly_pubkey_cmp(&other, &key) < 0);
    CHECK(secp521r1_xonly_pubkey_cmp(&key, NULL) > 0);
    CHECK(secp521r1_xonly_pubkey_cmp(NULL, &other) == 0);
    CHECK(!secp521r1_xonly_pubkey_serialize(x, &other));
    check_zero(x, sizeof(x));
    CHECK(!secp521r1_xonly_pubkey_parse(NULL, x));
    CHECK(!secp521r1_xonly_pubkey_parse(&other, NULL));
    check_zero(&other, sizeof(other));
    CHECK(!secp521r1_xonly_pubkey_serialize(NULL, &key));
    CHECK(!secp521r1_xonly_pubkey_serialize(x, NULL));
    CHECK(!secp521r1_xonly_pubkey_from_pubkey(NULL, &parity, &pub) && parity == 0);
    CHECK(!secp521r1_xonly_pubkey_tweak_add(NULL, &key, tweak));
    CHECK(!secp521r1_xonly_pubkey_tweak_add(&pub, &key, NULL));
    CHECK(!secp521r1_xonly_pubkey_tweak_add_check(NULL, 0, &key, tweak));

    /* Exercise the validation of an opaque value containing an odd-y point. */
    CHECK(secp521r1_ec_pubkey_create(&pub, seckey));
    CHECK(secp521r1_ec_pubkey_negate(&pub));
    memcpy(other.data, pub.data, sizeof(other.data));
    CHECK(!secp521r1_xonly_pubkey_serialize(x, &other));
    check_zero(x, sizeof(x));
    memset(tweak, 0, sizeof(tweak));
    CHECK(!secp521r1_xonly_pubkey_tweak_add(&pub, &other, tweak));
    check_zero(&pub, sizeof(pub));
    CHECK(!secp521r1_xonly_pubkey_tweak_add_check(x, 0, &other, tweak));

    CHECK(!secp521r1_keypair_create(NULL, seckey));
    CHECK(!secp521r1_keypair_create(&pair, NULL));
    CHECK(!secp521r1_keypair_sec(NULL, &pair));
    CHECK(!secp521r1_keypair_sec(seckey, NULL));
    check_zero(seckey, sizeof(seckey));
    CHECK(!secp521r1_keypair_pub(NULL, &pair));
    CHECK(!secp521r1_keypair_pub(&pub, NULL));
    CHECK(!secp521r1_keypair_xonly_pub(&key, &parity, NULL) && parity == 0);
    CHECK(!secp521r1_keypair_xonly_tweak_add(NULL, tweak));
    secp521r1_keypair_clear(NULL);
    BN_free(neg_one);
}

int main(void) {
    const uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES] = {7};
    const size_t size = secp521r1_context_preallocated_size();
    void *storage = malloc(size);
    secp521r1_context *context;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();

    CHECK(storage != NULL && group != NULL && ctx != NULL);
    context = secp521r1_context_preallocated_create(storage, size);
    CHECK(context != NULL && secp521r1_context_randomize(context, seed));
    check_vectors(context, group, ctx);
    check_invalid(group);
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
    return EXIT_SUCCESS;
}
