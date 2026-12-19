#include "secp521r1.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

/* JWS signing input (protected header {"alg":"ES512"} and payload "abc"). */
static const char signing_input[] = "eyJhbGciOiJFUzUxMiJ9.YWJj";

static EVP_PKEY *make_key(const EC_GROUP *group, const uint8_t *secret,
                         secp521r1_pubkey *public_key) {
    EC_POINT *point = EC_POINT_new(group);
    BIGNUM *scalar = BN_bin2bn(secret, SECP521R1_SECKEY_BYTES, NULL);
    uint8_t encoded[SECP521R1_UNCOMPRESSED_BYTES];
    EVP_PKEY_CTX *setup = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params;
    EVP_PKEY *key = NULL;

    CHECK(point != NULL && scalar != NULL && setup != NULL && builder != NULL);
    CHECK(EC_POINT_mul(group, point, scalar, NULL, NULL, NULL));
    CHECK(EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
                            encoded, sizeof(encoded), NULL) == sizeof(encoded));
    CHECK(secp521r1_ec_pubkey_parse(public_key, encoded, sizeof(encoded)));
    CHECK(OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, "secp521r1", 0));
    CHECK(OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, encoded, sizeof(encoded)));
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, scalar));
    params = OSSL_PARAM_BLD_to_param(builder);
    CHECK(params != NULL && EVP_PKEY_fromdata_init(setup) > 0);
    CHECK(EVP_PKEY_fromdata(setup, &key, EVP_PKEY_KEYPAIR, params) > 0);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    EVP_PKEY_CTX_free(setup);
    BN_free(scalar);
    EC_POINT_free(point);
    return key;
}

static int openssl_verify(EVP_PKEY *key, const uint8_t *der, size_t length,
                          const char *message) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int result;

    CHECK(ctx != NULL && EVP_DigestVerifyInit(ctx, NULL, EVP_sha512(), NULL, key) == 1);
    result = EVP_DigestVerify(ctx, der, length, (const uint8_t *)message, strlen(message));
    EVP_MD_CTX_free(ctx);
    return result;
}

static size_t openssl_sign(EVP_PKEY *key, uint8_t *der, size_t length) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    CHECK(ctx != NULL && EVP_DigestSignInit(ctx, NULL, EVP_sha512(), NULL, key) == 1);
    CHECK(EVP_DigestSign(ctx, der, &length, (const uint8_t *)signing_input,
                         strlen(signing_input)) == 1);
    EVP_MD_CTX_free(ctx);
    return length;
}

/* Independently convert DER to the fixed-width R || S representation
 * specified for ES512, and construct both S representatives. */
static void openssl_compact(uint8_t compact[2][SECP521R1_COMPACT_SIGNATURE_BYTES],
                            const uint8_t *der, size_t length, const BIGNUM *order) {
    const uint8_t *read = der;
    ECDSA_SIG *signature = d2i_ECDSA_SIG(NULL, &read, (long)length);
    const BIGNUM *r, *s;
    BIGNUM *other = BN_new();

    CHECK(signature != NULL && read == der + length && other != NULL);
    ECDSA_SIG_get0(signature, &r, &s);
    CHECK(BN_sub(other, order, s));
    CHECK(BN_bn2binpad(r, compact[0], SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    memcpy(compact[1], compact[0], SECP521R1_SECKEY_BYTES);
    CHECK(BN_bn2binpad(BN_cmp(s, other) < 0 ? s : other, compact[0] + SECP521R1_SECKEY_BYTES,
                       SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    CHECK(BN_bn2binpad(BN_cmp(s, other) < 0 ? other : s, compact[1] + SECP521R1_SECKEY_BYTES,
                       SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    BN_free(other);
    ECDSA_SIG_free(signature);
}

static size_t openssl_der(uint8_t *der, const uint8_t *compact) {
    ECDSA_SIG *signature = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(compact, SECP521R1_SECKEY_BYTES, NULL);
    BIGNUM *s = BN_bin2bn(compact + SECP521R1_SECKEY_BYTES, SECP521R1_SECKEY_BYTES, NULL);
    uint8_t *write = der;
    int length;

    CHECK(signature != NULL && r != NULL && s != NULL);
    CHECK(ECDSA_SIG_set0(signature, r, s));
    length = i2d_ECDSA_SIG(signature, NULL);
    CHECK(length > 0 && length <= SECP521R1_DER_SIGNATURE_MAX_BYTES);
    CHECK(i2d_ECDSA_SIG(signature, &write) == length);
    ECDSA_SIG_free(signature);
    return (size_t)length;
}

static void check_signatures(EVP_PKEY *key, EVP_PKEY *other_key,
                             const secp521r1_pubkey *public_key, const secp521r1_pubkey *other_public,
                             const uint8_t *secret, const BIGNUM *order) {
    uint8_t digest[SECP521R1_SHA512_BYTES], changed[sizeof(digest)];
    uint8_t source_der[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    uint8_t der[SECP521R1_DER_SIGNATURE_MAX_BYTES], serialized[sizeof(der)];
    uint8_t compact[2][SECP521R1_COMPACT_SIGNATURE_BYTES], actual[sizeof(compact[0])];
    secp521r1_ecdsa_signature signature, parsed, normalized;
    unsigned int digest_length, origin, high;
    size_t source_length, length, serialized_length;

    CHECK(EVP_Digest(signing_input, strlen(signing_input), digest, &digest_length, EVP_sha512(), NULL));
    CHECK(digest_length == sizeof(digest));
    memcpy(changed, digest, sizeof(changed));
    changed[0] ^= 1;

    for (origin = 0; origin < 2; ++origin) {
        if (origin == 0) {
            CHECK(secp521r1_ecdsa_sign_sha512(&signature, digest, secret));
            source_length = sizeof(source_der);
            CHECK(secp521r1_ecdsa_signature_serialize_der(source_der, &source_length, &signature));
            CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &signature));
            openssl_compact(compact, source_der, source_length, order);
            CHECK(memcmp(actual, compact[0], sizeof(actual)) == 0);
        } else {
            source_length = openssl_sign(key, source_der, sizeof(source_der));
            openssl_compact(compact, source_der, source_length, order);
        }
        /* Verify the untouched DER emitted by either signer. */
        CHECK(openssl_verify(key, source_der, source_length, signing_input) == 1);
        CHECK(secp521r1_ecdsa_signature_parse_der(&parsed, source_der, source_length));
        (void)secp521r1_ecdsa_signature_normalize(&normalized, &parsed);
        CHECK(secp521r1_ecdsa_verify_sha512(&normalized, digest, public_key));

        for (high = 0; high < 2; ++high) {
            length = openssl_der(der, compact[high]);
            CHECK(openssl_verify(key, der, length, signing_input) == 1);
            CHECK(openssl_verify(key, der, length, "altered") == 0);
            CHECK(openssl_verify(other_key, der, length, signing_input) == 0);

            CHECK(secp521r1_ecdsa_signature_parse_der(&parsed, der, length));
            CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact[high]));
            CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &parsed));
            CHECK(memcmp(actual, compact[high], sizeof(actual)) == 0);
            serialized_length = sizeof(serialized);
            CHECK(secp521r1_ecdsa_signature_serialize_der(serialized, &serialized_length, &signature));
            CHECK(serialized_length == length && memcmp(serialized, der, length) == 0);

            CHECK(secp521r1_ecdsa_verify_sha512(&parsed, digest, public_key) == !high);
            CHECK(secp521r1_ecdsa_verify_sha512(&signature, digest, public_key) == !high);
            CHECK(secp521r1_ecdsa_signature_normalize(&normalized, &signature) == (int)high);
            CHECK(secp521r1_ecdsa_verify_sha512(&normalized, digest, public_key));
            CHECK(!secp521r1_ecdsa_verify_sha512(&normalized, digest, other_public));
            CHECK(!secp521r1_ecdsa_verify_sha512(&normalized, changed, public_key));
            CHECK(!secp521r1_ecdsa_signature_parse_der(&parsed, der, length - 1));
            memset(actual, 0, SECP521R1_SECKEY_BYTES);
            CHECK(!secp521r1_ecdsa_signature_parse_compact(&parsed, actual));
        }
    }
}

static void check_ecdh(EVP_PKEY *key, EVP_PKEY *peer, const uint8_t *secret,
                       const secp521r1_pubkey *peer_public) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    uint8_t expected[SECP521R1_ECDH_BYTES], actual[sizeof(expected)];
    size_t length = sizeof(expected);

    CHECK(ctx != NULL && EVP_PKEY_derive_init(ctx) > 0);
    CHECK(EVP_PKEY_derive_set_peer(ctx, peer) > 0);
    CHECK(EVP_PKEY_derive(ctx, expected, &length) > 0);
    CHECK(length == sizeof(expected) && expected[0] == 0 && expected[1] == 0x08);
    CHECK(secp521r1_ecdh_raw(actual, peer_public, secret));
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
    EVP_PKEY_CTX_free(ctx);
}

int main(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    uint8_t secret[SECP521R1_SECKEY_BYTES] = {0}, other[sizeof(secret)] = {0};
    secp521r1_pubkey public_key, other_public;
    EVP_PKEY *key, *other_key;

    CHECK(group != NULL);
    /* The shared point 8G has a 66-byte x beginning 00 08. */
    secret[sizeof(secret) - 1] = 2;
    other[sizeof(other) - 1] = 4;
    key = make_key(group, secret, &public_key);
    other_key = make_key(group, other, &other_public);
    check_signatures(key, other_key, &public_key, &other_public, secret, EC_GROUP_get0_order(group));
    check_ecdh(key, other_key, secret, &other_public);
    check_ecdh(other_key, key, other, &public_key);
    EVP_PKEY_free(other_key);
    EVP_PKEY_free(key);
    EC_GROUP_free(group);
    return EXIT_SUCCESS;
}
