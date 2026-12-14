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

enum { ZERO, OUT_OF_RANGE, ORDER, ORDER_PLUS_ONE, ZERO_S, GOOD, NONCE_COUNT };
enum { SCALAR_BYTES = SECP521R1_SECKEY_BYTES };

static uint8_t candidates[NONCE_COUNT][SCALAR_BYTES];

typedef struct {
    const uint8_t *key;
    unsigned first, calls, stop_at;
    int always_zero;
} nonce_fixture;

static int supply_nonce(uint8_t nonce[SCALAR_BYTES], const uint8_t message[SCALAR_BYTES],
                         const uint8_t key[SCALAR_BYTES], unsigned int attempt, void *data) {
    static const uint8_t one[SCALAR_BYTES] = {[SCALAR_BYTES - 1] = 1};
    nonce_fixture *fixture = data;

    CHECK(memcmp(message, one, sizeof(one)) == 0);
    CHECK(memcmp(key, fixture->key, sizeof(one)) == 0);
    CHECK(attempt == fixture->calls++);
    if (attempt == fixture->stop_at) {
        memset(nonce, 0xff, SCALAR_BYTES);
        return 0;
    }
    CHECK(fixture->always_zero || fixture->first + attempt < NONCE_COUNT);
    memcpy(nonce, candidates[fixture->always_zero ? ZERO : fixture->first + attempt], SCALAR_BYTES);
    return 1;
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
    const uint8_t invalid_key[SCALAR_BYTES] = {0};
    const uint8_t one[SCALAR_BYTES] = {[SCALAR_BYTES - 1] = 1};
    const uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES] = {1};
    uint8_t seckey[SECP521R1_SECKEY_BYTES];
    uint8_t wide_digest[SCALAR_BYTES];
    uint8_t expected[SECP521R1_COMPACT_SIGNATURE_BYTES], actual[sizeof(expected)];
    const secp521r1_ecdsa_signature cleared = {{0}};
    secp521r1_ecdsa_signature direct, retried;
    secp521r1_pubkey public_key, recovered;
    const size_t context_size = secp521r1_context_preallocated_size();
    void *storage = malloc(context_size);
    secp521r1_context *context;
    nonce_fixture fixture;
    size_t i;
    int expected_id, retry_id;

    CHECK(storage != NULL);
    context = secp521r1_context_preallocated_create(storage, context_size);
    CHECK(context != NULL && secp521r1_context_randomize(context, seed));
    prepare_fixture(seckey);
    CHECK(secp521r1_ec_pubkey_create(&public_key, seckey));
    fixture = (nonce_fixture){seckey, GOOD, 0, NONCE_COUNT, 0};
    CHECK(secp521r1_ecdsa_sign_digest_with_nonce(NULL, &direct, &expected_id,
                                                  digest, sizeof(digest), seckey, supply_nonce, &fixture));
    CHECK(fixture.calls == 1);
    CHECK(secp521r1_ecdsa_signature_serialize_compact(expected, &direct));

    fixture = (nonce_fixture){seckey, ZERO, 0, NONCE_COUNT, 0};
    CHECK(secp521r1_ecdsa_sign_digest_with_nonce(NULL, &retried, NULL,
                                                  digest, sizeof(digest), seckey, supply_nonce, &fixture));
    CHECK(fixture.calls == NONCE_COUNT);
    CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &retried));
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);

    for (i = 0; i + 1 < sizeof(wide_digest); ++i) {
        wide_digest[i] = (uint8_t)((candidates[ORDER_PLUS_ONE][i] << 7)
                                    | (candidates[ORDER_PLUS_ONE][i + 1] >> 1));
    }
    wide_digest[i] = (uint8_t)(candidates[ORDER_PLUS_ONE][i] << 7);
    fixture.calls = 0;
    CHECK(secp521r1_ecdsa_sign_digest_with_nonce(context, &retried, &retry_id,
                                                  wide_digest, sizeof(wide_digest), seckey,
                                                  supply_nonce, &fixture));
    CHECK(fixture.calls == NONCE_COUNT && retry_id == expected_id);
    CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &retried));
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
    CHECK(secp521r1_ecdsa_verify_sha512(&retried, digest, &public_key));
    CHECK(secp521r1_ecdsa_recover_sha512(&recovered, &retried, retry_id, digest));
    CHECK(memcmp(&recovered, &public_key, sizeof(recovered)) == 0);

    fixture = (nonce_fixture){seckey, ZERO, 0, 1, 0};
    CHECK(!secp521r1_ecdsa_sign_digest_with_nonce(context, &retried, &retry_id,
                                                   digest, sizeof(digest), seckey, supply_nonce, &fixture));
    CHECK(fixture.calls == 2 && retry_id == 0);
    CHECK(memcmp(&retried, &cleared, sizeof(cleared)) == 0);

    retried = direct;
    retry_id = expected_id + 1;
    fixture = (nonce_fixture){seckey, ZERO, 0, 129, 1};
    CHECK(!secp521r1_ecdsa_sign_digest_with_nonce(NULL, &retried, &retry_id,
                                                   digest, sizeof(digest), seckey, supply_nonce, &fixture));
    CHECK(fixture.calls == 128 && retry_id == 0);
    CHECK(memcmp(&retried, &cleared, sizeof(cleared)) == 0);

    retried = direct;
    retry_id = expected_id + 1;
    fixture = (nonce_fixture){one, GOOD, 0, NONCE_COUNT, 0};
    CHECK(!secp521r1_ecdsa_sign_digest_with_nonce(context, &retried, &retry_id,
                                                   digest, sizeof(digest), invalid_key, supply_nonce, &fixture));
    CHECK(fixture.calls == 1 && retry_id == 0);
    CHECK(memcmp(&retried, &cleared, sizeof(cleared)) == 0);

    CHECK(secp521r1_ecdsa_sign_recoverable_sha512(&direct, &expected_id, digest, seckey));
    CHECK(secp521r1_ecdsa_sign_digest_with_nonce(context, &retried, &retry_id,
                                                  digest, sizeof(digest), seckey, NULL, &fixture));
    CHECK(retry_id == expected_id && memcmp(&retried, &direct, sizeof(retried)) == 0);
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    return EXIT_SUCCESS;
}
