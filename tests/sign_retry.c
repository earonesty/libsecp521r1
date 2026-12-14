#include "secp521r1.h"
#include "nonce.h"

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

enum { ZERO, OUT_OF_RANGE, ORDER, ORDER_PLUS_ONE, ZERO_S, GOOD, NONCE_COUNT };

static uint8_t candidates[NONCE_COUNT][SCALAR_BYTES];
static unsigned next_candidate;

void test_nonce_generate(rfc6979_nonce *nonce, uint8_t out[SCALAR_BYTES]) {
    (void)nonce;
    CHECK(next_candidate < NONCE_COUNT);
    memcpy(out, candidates[next_candidate++], SCALAR_BYTES);
}

static void prepare_fixture(uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *x = BN_new(), *key = BN_new(), *above = BN_new();
    const BIGNUM *order;

    CHECK(group != NULL && ctx != NULL && x != NULL && key != NULL && above != NULL);
    order = EC_GROUP_get0_order(group);
    CHECK(order != NULL);
    memset(candidates[OUT_OF_RANGE], 0xff, SCALAR_BYTES);
    CHECK(BN_bn2binpad(order, candidates[ORDER], SCALAR_BYTES) == SCALAR_BYTES);
    CHECK(BN_copy(above, order) != NULL && BN_add_word(above, 1));
    CHECK(BN_bn2binpad(above, candidates[ORDER_PLUS_ONE], SCALAR_BYTES) == SCALAR_BYTES);
    candidates[ZERO_S][SCALAR_BYTES - 1] = 1;
    candidates[GOOD][SCALAR_BYTES - 1] = 2;

    /* For digest 1 and k = 1, d = -x(G)^(-1) mod n gives r*d + 1 = 0. */
    CHECK(EC_POINT_get_affine_coordinates(group, EC_GROUP_get0_generator(group), x, NULL, ctx));
    CHECK(BN_mod_inverse(key, x, order, ctx) != NULL);
    CHECK(BN_sub(key, order, key));
    CHECK(BN_bn2binpad(key, seckey, SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    BN_free(above);
    BN_free(key);
    BN_free(x);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
}

int main(void) {
    const uint8_t digest[SECP521R1_SHA512_BYTES] = {[SECP521R1_SHA512_BYTES - 1] = 1};
    const uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES] = {1};
    uint8_t seckey[SECP521R1_SECKEY_BYTES];
    uint8_t expected[SECP521R1_COMPACT_SIGNATURE_BYTES], actual[sizeof(expected)];
    secp521r1_ecdsa_signature direct, retried;
    secp521r1_pubkey public_key, recovered;
    const size_t context_size = secp521r1_context_preallocated_size();
    void *storage = malloc(context_size);
    secp521r1_context *context;
    int expected_id, retry_id;

    CHECK(storage != NULL);
    context = secp521r1_context_preallocated_create(storage, context_size);
    CHECK(context != NULL && secp521r1_context_randomize(context, seed));
    prepare_fixture(seckey);
    CHECK(secp521r1_ec_pubkey_create(&public_key, seckey));
    next_candidate = GOOD;
    CHECK(secp521r1_ecdsa_sign_recoverable_sha512(&direct, &expected_id, digest, seckey));
    CHECK(next_candidate == NONCE_COUNT);
    CHECK(secp521r1_ecdsa_signature_serialize_compact(expected, &direct));

    next_candidate = ZERO;
    CHECK(secp521r1_ecdsa_sign_sha512(&retried, digest, seckey));
    CHECK(next_candidate == NONCE_COUNT);
    CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &retried));
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);

    next_candidate = ZERO;
    CHECK(secp521r1_ecdsa_sign_recoverable_sha512_with_context(context, &retried, &retry_id, digest, seckey));
    CHECK(next_candidate == NONCE_COUNT && retry_id == expected_id);
    CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &retried));
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
    CHECK(secp521r1_ecdsa_verify_sha512(&retried, digest, &public_key));
    CHECK(secp521r1_ecdsa_recover_sha512(&recovered, &retried, retry_id, digest));
    CHECK(memcmp(&recovered, &public_key, sizeof(recovered)) == 0);

    secp521r1_context_preallocated_destroy(context);
    free(storage);
    return EXIT_SUCCESS;
}
