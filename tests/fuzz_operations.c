#include "secp521r1.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <stdlib.h>
#include <string.h>

enum { SCALAR_BYTES = SECP521R1_SECKEY_BYTES, DIGEST_BYTES = 96 };

static void require(int result) {
    if (!result) {
        abort();
    }
}

static void check_pubkeys(const secp521r1_pubkey *a, const secp521r1_pubkey *b) {
    uint8_t first[SECP521R1_COMPRESSED_BYTES], second[sizeof(first)];
    size_t first_len = sizeof(first), second_len = sizeof(second);

    require(secp521r1_ec_pubkey_serialize(first, &first_len, a, SECP521R1_EC_COMPRESSED));
    require(secp521r1_ec_pubkey_serialize(second, &second_len, b, SECP521R1_EC_COMPRESSED));
    require(first_len == sizeof(first) && second_len == sizeof(second));
    require(memcmp(first, second, sizeof(first)) == 0);
}

/* Derive the public point and validate the scalar independently of the
 * library under test. The scalar inputs and all test keys are synthetic. */
static int oracle_key(const EC_GROUP *group, const uint8_t *secret, EC_POINT *point,
                      const secp521r1_pubkey *actual) {
    BIGNUM *scalar = BN_bin2bn(secret, SCALAR_BYTES, NULL);
    uint8_t encoded[SECP521R1_COMPRESSED_BYTES], expected[sizeof(encoded)];
    size_t length = sizeof(encoded);
    int valid;

    require(scalar != NULL);
    valid = !BN_is_zero(scalar) && BN_cmp(scalar, EC_GROUP_get0_order(group)) < 0;
    if (valid) {
        require(EC_POINT_mul(group, point, scalar, NULL, NULL, NULL));
        require(EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED,
                                  expected, sizeof(expected), NULL) == sizeof(expected));
        require(secp521r1_ec_pubkey_serialize(encoded, &length, actual, SECP521R1_EC_COMPRESSED));
        require(length == sizeof(encoded) && memcmp(encoded, expected, length) == 0);
    }
    BN_free(scalar);
    return valid;
}

static void oracle_verify(const EC_GROUP *group, const EC_POINT *point,
                          const secp521r1_ecdsa_signature *signature,
                          const uint8_t *digest, size_t length) {
    char curve[] = "secp521r1";
    uint8_t public_key[SECP521R1_UNCOMPRESSED_BYTES];
    uint8_t der[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    size_t der_len = sizeof(der);
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *setup = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_CTX *verify;
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, curve, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, public_key, sizeof(public_key)),
        OSSL_PARAM_END
    };

    require(setup != NULL);
    require(EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
                              public_key, sizeof(public_key), NULL) == sizeof(public_key));
    require(EVP_PKEY_fromdata_init(setup) > 0);
    require(EVP_PKEY_fromdata(setup, &key, EVP_PKEY_PUBLIC_KEY, params) > 0);
    verify = EVP_PKEY_CTX_new(key, NULL);
    require(verify != NULL && EVP_PKEY_verify_init(verify) > 0);
    require(secp521r1_ecdsa_signature_serialize_der(der, &der_len, signature));
    require(EVP_PKEY_verify(verify, der, der_len, digest, length) == 1);
    EVP_PKEY_CTX_free(verify);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(setup);
}

static void oracle_ecdh(const EC_GROUP *group, const EC_POINT *peer,
                        const uint8_t *secret, const uint8_t *actual) {
    BIGNUM *scalar = BN_bin2bn(secret, SCALAR_BYTES, NULL), *x = BN_new();
    EC_POINT *shared = EC_POINT_new(group);
    uint8_t expected[SECP521R1_ECDH_BYTES];

    require(scalar != NULL && x != NULL && shared != NULL);
    require(EC_POINT_mul(group, shared, NULL, peer, scalar, NULL));
    require(EC_POINT_get_affine_coordinates(group, shared, x, NULL, NULL));
    require(BN_bn2binpad(x, expected, sizeof(expected)) == (int)sizeof(expected));
    require(memcmp(expected, actual, sizeof(expected)) == 0);
    EC_POINT_free(shared);
    BN_free(x);
    BN_free(scalar);
}

static int copy_x(uint8_t *out, size_t length, const uint8_t *x, const uint8_t *y, void *data) {
    const uint8_t *control = data;

    (void)y;
    require(length == SECP521R1_ECDH_BYTES);
    if (*control & 32u) {
        out[0] = x[0];
        return 0;
    }
    memcpy(out, x, length);
    return 1;
}

static void fuzz_ecdh(const EC_GROUP *group, const secp521r1_context *context, const uint8_t *secret,
                      const uint8_t *peer_secret, uint8_t control) {
    secp521r1_pubkey pubkey, peer;
    EC_POINT *own_point = EC_POINT_new(group), *peer_point = EC_POINT_new(group);
    uint8_t raw[SECP521R1_ECDH_BYTES], guarded[sizeof(raw) + 2], other[sizeof(raw)];
    uint8_t *derived = guarded + 1;
    const uint8_t zero[sizeof(raw)] = {0};
    const int own_valid = secp521r1_ec_pubkey_create_with_context(context, &pubkey, secret);
    const int peer_valid = secp521r1_ec_pubkey_create_with_context(context, &peer, peer_secret);
    const int expected = own_valid && peer_valid;

    require(own_point != NULL && peer_point != NULL);
    require(own_valid == oracle_key(group, secret, own_point, &pubkey));
    require(peer_valid == oracle_key(group, peer_secret, peer_point, &peer));
    memset(raw, 0xaa, sizeof(raw));
    memset(guarded, 0xaa, sizeof(guarded));
    require(secp521r1_ecdh_raw_with_context(context, raw, &peer, secret) == expected);
    require(secp521r1_ecdh_derive_with_context(context, derived, sizeof(raw), &peer, secret,
                                               copy_x, &control) == (expected && !(control & 32u)));
    require(memcmp(derived, (control & 32u) ? zero : raw, sizeof(raw)) == 0);
    require(guarded[0] == 0xaa && guarded[sizeof(guarded) - 1] == 0xaa);
    memcpy(other, secret, sizeof(other));
    require(secp521r1_ecdh_raw_with_context(context, other, &peer, other) == expected);
    require(memcmp(other, raw, sizeof(other)) == 0);
    if (expected) {
        oracle_ecdh(group, peer_point, secret, raw);
        require(secp521r1_ecdh_raw(other, &pubkey, peer_secret));
        require(memcmp(other, raw, sizeof(raw)) == 0);
    } else {
        require(memcmp(raw, zero, sizeof(raw)) == 0);
    }
    EC_POINT_free(peer_point);
    EC_POINT_free(own_point);
}

static int test_nonce(uint8_t nonce[SCALAR_BYTES], const uint8_t *message,
                      const uint8_t *key, unsigned int attempt, void *data) {
    (void)message;
    (void)key;
    /* The first candidate is fuzzed. Fall back to distinct scalars to
     * exercise rejection without making successful signing depend on it. */
    if (attempt == 0) {
        memcpy(nonce, data, SCALAR_BYTES);
    } else {
        memset(nonce, 0, SCALAR_BYTES);
        nonce[SCALAR_BYTES - 1] = (uint8_t)attempt;
    }
    return 1;
}

static void fuzz_sign(const EC_GROUP *group, const secp521r1_context *context, const uint8_t *secret,
                      uint8_t *nonce, const uint8_t *digest, uint8_t control) {
    const size_t length = (control & 32u) ? 0 : ((control & 64u) ? DIGEST_BYTES : 32);
    secp521r1_ecdsa_signature signature;
    const secp521r1_ecdsa_signature zero = {{0}};
    secp521r1_pubkey pubkey, recovered;
    EC_POINT *point = EC_POINT_new(group);
    int recovery_id = -1;
    const int valid_key = secp521r1_ec_pubkey_create_with_context(context, &pubkey, secret);
    const int expected = length != 0 && valid_key;
    int signed_ok;

    memset(&signature, 0xaa, sizeof(signature));
    signed_ok = secp521r1_ecdsa_sign_digest_with_nonce(
        context, &signature, &recovery_id, digest, length, secret, (control & 1u) ? test_nonce : NULL, nonce);

    require(point != NULL && valid_key == oracle_key(group, secret, point, &pubkey));
    require(signed_ok == expected);
    if (expected) {
        require(secp521r1_ecdsa_verify_digest(&signature, digest, length, &pubkey));
        require(secp521r1_ecdsa_recover_digest(&recovered, &signature, recovery_id, digest, length));
        check_pubkeys(&recovered, &pubkey);
        oracle_verify(group, point, &signature, digest, length);
    } else {
        require(recovery_id == 0 && memcmp(&signature, &zero, sizeof(zero)) == 0);
    }
    EC_POINT_free(point);
}

static void fuzz_tweak(const EC_GROUP *group, const secp521r1_context *context, const uint8_t *secret, const uint8_t *tweak) {
    secp521r1_keypair keypair;
    secp521r1_xonly_pubkey xonly;
    secp521r1_pubkey expected, actual;
    const secp521r1_keypair zero = {{0}};
    const int valid = secp521r1_keypair_create_with_context(context, &keypair, secret);

    EC_POINT *point = EC_POINT_new(group);
    BIGNUM *key = BN_bin2bn(secret, SCALAR_BYTES, NULL);
    BIGNUM *addend = BN_bin2bn(tweak, SCALAR_BYTES, NULL), *y = BN_new();
    BN_CTX *bnctx = BN_CTX_new();
    const BIGNUM *order = EC_GROUP_get0_order(group);
    int expected_valid;

    require(point != NULL && key != NULL && addend != NULL && y != NULL && bnctx != NULL);
    expected_valid = !BN_is_zero(key) && BN_cmp(key, order) < 0;
    require(valid == expected_valid);
    if (valid) {
        int tweaked, tweak_valid;
        uint8_t corrected[SCALAR_BYTES];

        require(secp521r1_keypair_pub(&actual, &keypair));
        require(oracle_key(group, secret, point, &actual));
        require(EC_POINT_get_affine_coordinates(group, point, NULL, y, bnctx));
        if (BN_is_odd(y)) {
            require(BN_sub(key, order, key));
        }
        tweak_valid = BN_cmp(addend, order) < 0;
        require(BN_mod_add(key, key, addend, order, bnctx));
        tweak_valid = tweak_valid && !BN_is_zero(key);
        require(secp521r1_keypair_xonly_pub(&xonly, NULL, &keypair));
        tweaked = secp521r1_xonly_pubkey_tweak_add(&expected, &xonly, tweak);
        require(tweaked == tweak_valid);
        require(secp521r1_keypair_xonly_tweak_add_with_context(context, &keypair, tweak) == tweaked);
        if (tweaked) {
            require(secp521r1_keypair_pub(&actual, &keypair));
            check_pubkeys(&actual, &expected);
            require(BN_bn2binpad(key, corrected, sizeof(corrected)) == (int)sizeof(corrected));
            require(oracle_key(group, corrected, point, &actual));
        } else {
            require(memcmp(&keypair, &zero, sizeof(zero)) == 0);
        }
    } else {
        require(memcmp(&keypair, &zero, sizeof(zero)) == 0);
    }
    BN_CTX_free(bnctx);
    BN_free(y);
    BN_free(addend);
    BN_free(key);
    EC_POINT_free(point);
    secp521r1_keypair_clear(&keypair);
    require(memcmp(&keypair, &zero, sizeof(zero)) == 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t input[1 + 2 * SCALAR_BYTES + DIGEST_BYTES] = {
        [SCALAR_BYTES] = 7, [2 * SCALAR_BYTES] = 13
    };
    uint8_t *secret = input + 1, *other = secret + SCALAR_BYTES, *digest = other + SCALAR_BYTES;
    secp521r1_context *context = NULL;
    uint8_t *storage = NULL;
    const size_t context_size = secp521r1_context_preallocated_size();
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    uint8_t control;

    require(group != NULL);
    memcpy(input, data, size < sizeof(input) ? size : sizeof(input));
    control = input[0];
    if (!(control & 8u)) {
        secret[0] &= 1u;
        other[0] &= 1u;
    }
    if (control & 16u) {
        storage = malloc(context_size + 1);
        require(storage != NULL);
        memset(storage, 0xaa, context_size + 1);
        require(secp521r1_context_preallocated_create(storage, context_size - 1) == NULL);
        context = secp521r1_context_preallocated_create(storage, context_size);
        require(context != NULL && secp521r1_context_randomize(context, digest));
        if (control & 128u) {
            uint8_t *copy = malloc(context_size + 1);
            secp521r1_context *cloned;

            require(copy != NULL);
            memset(copy, 0xaa, context_size + 1);
            require(secp521r1_context_preallocated_clone(context, storage, context_size) == NULL);
            require(secp521r1_context_preallocated_clone(context, copy, context_size - 1) == NULL);
            cloned = secp521r1_context_preallocated_clone(context, copy, context_size);
            require(cloned != NULL && memcmp(copy, storage, context_size) == 0);
            require(secp521r1_context_randomize(context, NULL));
            for (size_t i = 0; i < context_size; ++i) {
                require(storage[i] == 0);
            }
            require(secp521r1_context_randomize(cloned, digest + SECP521R1_CONTEXT_SEED_BYTES));
            secp521r1_context_preallocated_destroy(context);
            require(storage[context_size] == 0xaa);
            free(storage);
            storage = copy;
            context = cloned;
        }
    }
    switch (control & 3u) {
    case 2:
        fuzz_ecdh(group, context, secret, other, control);
        break;
    case 3:
        fuzz_tweak(group, context, secret, other);
        break;
    default:
        fuzz_sign(group, context, secret, other, digest, control);
        break;
    }
    secp521r1_context_preallocated_destroy(context);
    if (storage != NULL) {
        for (size_t i = 0; i < context_size; ++i) {
            require(storage[i] == 0);
        }
        require(storage[context_size] == 0xaa);
    }
    free(storage);
    EC_GROUP_free(group);
    return 0;
}
