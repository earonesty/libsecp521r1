#include "secp521r1.h"
#include "testutil.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static void check_operations(const secp521r1_context *context) {
    uint8_t key[SECP521R1_SECKEY_BYTES] = {0}, peer_key[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t expected_x[SECP521R1_ECDH_BYTES], actual_x[SECP521R1_ECDH_BYTES];
    uint8_t digest[SECP521R1_SHA512_BYTES] = {3};
    const uint8_t zero_x[SECP521R1_ECDH_BYTES] = {0};
    secp521r1_pubkey expected, actual, peer, recovered;
    secp521r1_ecdsa_signature expected_sig, actual_sig;
    int expected_id, actual_id;

    key[sizeof(key) - 1] = 7;
    peer_key[sizeof(peer_key) - 1] = 13;
    CHECK(secp521r1_ec_pubkey_create(&expected, key));
    CHECK(secp521r1_ec_pubkey_create_with_context(context, &actual, key));
    CHECK(memcmp(&expected, &actual, sizeof(actual)) == 0);

    CHECK(secp521r1_ec_pubkey_create(&peer, peer_key));
    CHECK(secp521r1_ecdh_raw(expected_x, &peer, key));
    CHECK(secp521r1_ecdh_raw_with_context(context, actual_x, &peer, key));
    CHECK(memcmp(expected_x, actual_x, sizeof(actual_x)) == 0);
    CHECK(secp521r1_ecdh_raw_with_context(context, peer_key, &expected, peer_key));
    CHECK(memcmp(expected_x, peer_key, sizeof(expected_x)) == 0);
    CHECK(secp521r1_ecdh_derive(expected_x, sizeof(expected_x), &peer, key, test_ecdh_fold, NULL));
    CHECK(secp521r1_ecdh_derive_with_context(context, actual_x, sizeof(actual_x), &peer, key,
                                             test_ecdh_fold, NULL));
    CHECK(memcmp(expected_x, actual_x, sizeof(actual_x)) == 0);

    CHECK(secp521r1_ecdsa_sign_recoverable_sha512(&expected_sig, &expected_id, digest, key));
    CHECK(secp521r1_ecdsa_sign_sha512_with_context(context, &actual_sig, digest, key));
    CHECK(memcmp(&expected_sig, &actual_sig, sizeof(actual_sig)) == 0);
    CHECK(secp521r1_ecdsa_verify_sha512(&actual_sig, digest, &expected));
    CHECK(secp521r1_ecdsa_sign_recoverable_sha512_with_context(context, &actual_sig, &actual_id, digest, key));
    CHECK(actual_id == expected_id);
    CHECK(memcmp(&expected_sig, &actual_sig, sizeof(actual_sig)) == 0);
    CHECK(secp521r1_ecdsa_recover_sha512(&recovered, &actual_sig, actual_id, digest));
    CHECK(memcmp(&expected, &recovered, sizeof(recovered)) == 0);

    memset(key, 0, sizeof(key));
    CHECK(!secp521r1_ecdh_raw_with_context(context, actual_x, &peer, key));
    CHECK(memcmp(actual_x, zero_x, sizeof(actual_x)) == 0);
    CHECK(!secp521r1_ec_pubkey_create_with_context(context, &actual, key));
    CHECK(!secp521r1_ecdsa_sign_recoverable_sha512_with_context(context, &actual_sig, &actual_id, digest, key));
    CHECK(actual_id == 0);
}

int main(void) {
    const size_t size = secp521r1_context_preallocated_size();
    const size_t alignment = secp521r1_context_preallocated_alignment();
    uint8_t *memory = malloc(size + alignment), *previous = malloc(size), *zero = calloc(1, size);
    uint8_t *copy = malloc(size + alignment);
    uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES] = {0};
    secp521r1_context *context, *cloned;

    CHECK(memory != NULL && previous != NULL && zero != NULL && copy != NULL);
    CHECK(alignment > 0 && (uintptr_t)memory % alignment == 0);
    memset(memory, 0xaa, size + alignment);
    CHECK(secp521r1_context_preallocated_create(NULL, size) == NULL);
    CHECK(secp521r1_context_preallocated_create(memory, size - 1) == NULL);
    CHECK(alignment == 1 || secp521r1_context_preallocated_create(memory + 1, size) == NULL);
    CHECK(memory[0] == 0xaa);
    context = secp521r1_context_preallocated_create(memory + alignment, size);
    CHECK(context != NULL && secp521r1_context_preallocated_clone(context, memory, size) == NULL);
    memset(memory, 0xaa, size + alignment);
    context = secp521r1_context_preallocated_create(memory, size);
    CHECK(context != NULL && memory[size] == 0xaa);

    CHECK(!secp521r1_context_randomize(NULL, seed));
    check_operations(NULL);
    check_operations(context);
    CHECK(secp521r1_context_randomize(context, seed));
    check_operations(context);
    memcpy(previous, memory, size);
    memset(copy, 0xaa, size + alignment);
    CHECK(secp521r1_context_preallocated_clone(NULL, copy, size) == NULL);
    CHECK(secp521r1_context_preallocated_clone(context, NULL, size) == NULL);
    CHECK(secp521r1_context_preallocated_clone(context, copy, size - 1) == NULL);
    CHECK(alignment == 1 || secp521r1_context_preallocated_clone(context, copy + 1, size) == NULL);
    CHECK(copy[0] == 0xaa && copy[size] == 0xaa);
    CHECK(secp521r1_context_preallocated_clone(context, memory, size) == NULL);
    CHECK(secp521r1_context_preallocated_clone(context, memory + alignment, size) == NULL);
    CHECK(memcmp(previous, memory, size) == 0 && memory[size] == 0xaa);
    cloned = secp521r1_context_preallocated_clone(context, copy, size);
    CHECK(cloned != NULL && memcmp(previous, copy, size) == 0 && copy[size] == 0xaa);
    check_operations(cloned);

    seed[0] = 2;
    CHECK(secp521r1_context_randomize(context, seed));
    CHECK(memcmp(previous, memory, size) != 0);
    check_operations(context);
    CHECK(secp521r1_context_randomize(context, NULL));
    CHECK(memcmp(memory, zero, size) == 0);
    check_operations(context);
    CHECK(secp521r1_context_randomize(context, seed));
    secp521r1_context_preallocated_destroy(context);
    secp521r1_context_preallocated_destroy(NULL);
    CHECK(memcmp(memory, zero, size) == 0 && memory[size] == 0xaa);
    CHECK(memcmp(previous, copy, size) == 0);
    check_operations(cloned);
    CHECK(secp521r1_context_randomize(cloned, seed));
    CHECK(memcmp(previous, copy, size) != 0);
    check_operations(cloned);
    secp521r1_context_preallocated_destroy(cloned);
    CHECK(memcmp(copy, zero, size) == 0 && copy[size] == 0xaa);
    free(copy);
    free(zero);
    free(previous);
    free(memory);
    return EXIT_SUCCESS;
}
