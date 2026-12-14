#include <secp521r1.h>

#include <stdio.h>
#include <stdlib.h>

int main(void) {
    /* SHA-512 of "abc". The caller supplies the precomputed digest. */
    uint8_t digest[SECP521R1_SHA512_BYTES] = {
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49,
        0xae, 0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
        0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a,
        0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
        0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f,
        0xa5, 0x4c, 0xa4, 0x9f,
    };
    uint8_t scalar[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t der[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    size_t length = sizeof(der);
    secp521r1_pubkey key;
    secp521r1_ecdsa_signature signature, received;

    /* This scalar is a public fixture. Applications sign with their
     * own private key using a randomized context. */
    scalar[sizeof(scalar) - 1] = 2;
    if (!secp521r1_ec_pubkey_create(&key, scalar) ||
        !secp521r1_ecdsa_sign_sha512(&signature, digest, scalar) ||
        !secp521r1_ecdsa_signature_serialize_der(der, &length, &signature) ||
        !secp521r1_ecdsa_signature_parse_der(&received, der, length) ||
        !secp521r1_ecdsa_verify_sha512(&received, digest, &key)) {
        fputs("P-521 ECDSA fixture failed\n", stderr);
        return EXIT_FAILURE;
    }
    digest[0] ^= 1;
    if (secp521r1_ecdsa_verify_sha512(&received, digest, &key)) {
        fputs("P-521 ECDSA accepted a changed digest\n", stderr);
        return EXIT_FAILURE;
    }
    puts("P-521 ECDSA fixture passed");
    return EXIT_SUCCESS;
}
