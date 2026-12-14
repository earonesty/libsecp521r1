#include "secp521r1.h"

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

static void fuzz_ecdh(const secp521r1_context *context, const uint8_t *secret,
                      const uint8_t *peer_secret, uint8_t control) {
    secp521r1_pubkey pubkey, peer;
    uint8_t raw[SECP521R1_ECDH_BYTES], derived[sizeof(raw)], other[sizeof(raw)];
    const uint8_t zero[sizeof(raw)] = {0};
    const int own_valid = secp521r1_ec_pubkey_create(&pubkey, secret);
    const int peer_valid = secp521r1_ec_pubkey_create(&peer, peer_secret);
    const int expected = own_valid && peer_valid;

    require(secp521r1_ecdh_raw_with_context(context, raw, &peer, secret) == expected);
    require(secp521r1_ecdh_derive_with_context(context, derived, sizeof(derived), &peer, secret,
                                               copy_x, &control) == (expected && !(control & 32u)));
    require(memcmp(derived, (control & 32u) ? zero : raw, sizeof(derived)) == 0);
    if (expected) {
        require(secp521r1_ecdh_raw(other, &pubkey, peer_secret));
        require(memcmp(other, raw, sizeof(raw)) == 0);
    } else {
        require(memcmp(raw, zero, sizeof(raw)) == 0);
    }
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

static void fuzz_sign(const secp521r1_context *context, const uint8_t *secret,
                      uint8_t *nonce, const uint8_t *digest, uint8_t control) {
    const size_t length = (control & 32u) ? 0 : ((control & 64u) ? DIGEST_BYTES : 32);
    secp521r1_ecdsa_signature signature;
    const secp521r1_ecdsa_signature zero = {{0}};
    secp521r1_pubkey pubkey, recovered;
    int recovery_id = -1;
    const int valid_key = secp521r1_ec_pubkey_create(&pubkey, secret);
    const int expected = length != 0 && valid_key;
    const int signed_ok = secp521r1_ecdsa_sign_digest_with_nonce(
        context, &signature, &recovery_id, digest, length, secret, (control & 1u) ? test_nonce : NULL, nonce);

    require(signed_ok == expected);
    if (expected) {
        require(secp521r1_ecdsa_verify_digest(&signature, digest, length, &pubkey));
        require(secp521r1_ecdsa_recover_digest(&recovered, &signature, recovery_id, digest, length));
        check_pubkeys(&recovered, &pubkey);
    } else {
        require(recovery_id == 0 && memcmp(&signature, &zero, sizeof(zero)) == 0);
    }
}

static void fuzz_tweak(const secp521r1_context *context, const uint8_t *secret, const uint8_t *tweak) {
    secp521r1_keypair keypair;
    secp521r1_xonly_pubkey xonly;
    secp521r1_pubkey expected, actual;
    const secp521r1_keypair zero = {{0}};
    const int valid = secp521r1_keypair_create_with_context(context, &keypair, secret);

    if (valid) {
        int tweaked;

        require(secp521r1_keypair_xonly_pub(&xonly, NULL, &keypair));
        tweaked = secp521r1_xonly_pubkey_tweak_add(&expected, &xonly, tweak);
        require(secp521r1_keypair_xonly_tweak_add_with_context(context, &keypair, tweak) == tweaked);
        if (tweaked) {
            require(secp521r1_keypair_pub(&actual, &keypair));
            check_pubkeys(&actual, &expected);
        } else {
            require(memcmp(&keypair, &zero, sizeof(zero)) == 0);
        }
    } else {
        require(memcmp(&keypair, &zero, sizeof(zero)) == 0);
    }
    secp521r1_keypair_clear(&keypair);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t input[1 + 2 * SCALAR_BYTES + DIGEST_BYTES] = {
        [SCALAR_BYTES] = 7, [2 * SCALAR_BYTES] = 13
    };
    uint8_t *secret = input + 1, *other = secret + SCALAR_BYTES, *digest = other + SCALAR_BYTES;
    secp521r1_context *context = NULL;
    void *storage = NULL;
    uint8_t control;

    memcpy(input, data, size < sizeof(input) ? size : sizeof(input));
    control = input[0];
    if (!(control & 8u)) {
        secret[0] &= 1u;
        other[0] &= 1u;
    }
    if (control & 16u) {
        const size_t context_size = secp521r1_context_preallocated_size();

        storage = malloc(context_size);
        require(storage != NULL);
        context = secp521r1_context_preallocated_create(storage, context_size);
        require(context != NULL && secp521r1_context_randomize(context, digest));
    }
    switch (control & 3u) {
    case 2:
        fuzz_ecdh(context, secret, other, control);
        break;
    case 3:
        fuzz_tweak(context, secret, other);
        break;
    default:
        fuzz_sign(context, secret, other, digest, control);
        break;
    }
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    return 0;
}
