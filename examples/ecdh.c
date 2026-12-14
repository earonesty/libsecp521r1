#include <secp521r1.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int encode_public_key(uint8_t encoded[SECP521R1_COMPRESSED_BYTES],
                             const uint8_t secret[SECP521R1_SECKEY_BYTES]) {
    secp521r1_pubkey key;
    size_t length = SECP521R1_COMPRESSED_BYTES;

    return secp521r1_ec_pubkey_create(&key, secret) &&
        secp521r1_ec_pubkey_serialize(encoded, &length, &key, SECP521R1_EC_COMPRESSED) &&
        length == SECP521R1_COMPRESSED_BYTES;
}

int main(void) {
    /* Public test fixture x(6G), computed with the affine table generator. */
    static const uint8_t expected[SECP521R1_ECDH_BYTES] = {
        0x01, 0xee, 0x45, 0x69, 0xd6, 0xcd, 0xb5, 0x92, 0x19, 0x53, 0x2e, 0xff,
        0x34, 0xf9, 0x44, 0x80, 0xd1, 0x95, 0x62, 0x3d, 0x30, 0x97, 0x7f, 0xd7,
        0x1c, 0xf3, 0x98, 0x15, 0x06, 0xad, 0xe4, 0xab, 0x01, 0x52, 0x5f, 0xbc,
        0xca, 0x16, 0x15, 0x3f, 0x73, 0x94, 0xe0, 0x72, 0x7a, 0x23, 0x95, 0x31,
        0xbe, 0x8c, 0x2f, 0x66, 0xe9, 0x56, 0x57, 0xf3, 0x80, 0xae, 0x23, 0x73,
        0x1b, 0xed, 0xf7, 0x92, 0x06, 0xb9,
    };
    uint8_t alice_scalar[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t bob_scalar[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t alice_wire[SECP521R1_COMPRESSED_BYTES], bob_wire[SECP521R1_COMPRESSED_BYTES];
    uint8_t alice_output[SECP521R1_ECDH_BYTES], bob_output[SECP521R1_ECDH_BYTES];
    secp521r1_pubkey alice_key, bob_key;

    /* These scalars are public fixtures. Applications generate private
     * scalars with a cryptographic RNG and use a randomized context. */
    alice_scalar[sizeof(alice_scalar) - 1] = 2;
    bob_scalar[sizeof(bob_scalar) - 1] = 3;
    if (!encode_public_key(alice_wire, alice_scalar) ||
        !encode_public_key(bob_wire, bob_scalar) ||
        !secp521r1_ec_pubkey_parse(&alice_key, alice_wire, sizeof(alice_wire)) ||
        !secp521r1_ec_pubkey_parse(&bob_key, bob_wire, sizeof(bob_wire)) ||
        !secp521r1_ecdh_raw(alice_output, &bob_key, alice_scalar) ||
        !secp521r1_ecdh_raw(bob_output, &alice_key, bob_scalar) ||
        memcmp(alice_output, expected, sizeof(expected)) != 0 ||
        memcmp(bob_output, expected, sizeof(expected)) != 0) {
        fputs("P-521 ECDH fixture failed\n", stderr);
        return EXIT_FAILURE;
    }
    /* A protocol passes the raw output to its authenticated key schedule. */
    puts("P-521 ECDH fixture passed");
    return EXIT_SUCCESS;
}
