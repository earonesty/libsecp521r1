#include <secp521r1.h>

#include <stdio.h>
#include <stdlib.h>

int main(void) {
    uint8_t secret[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t encoded[SECP521R1_COMPRESSED_BYTES];
    size_t length = sizeof(encoded), i;
    secp521r1_pubkey key;

    /* Use the public test scalar 1 to encode the standard generator.
     * Real applications obtain private keys from a cryptographic RNG. */
    secret[sizeof(secret) - 1] = 1;
    if (!secp521r1_ec_pubkey_create(&key, secret) ||
        !secp521r1_ec_pubkey_serialize(encoded, &length, &key, SECP521R1_EC_COMPRESSED)) {
        return EXIT_FAILURE;
    }
    for (i = 0; i < length; ++i) {
        printf("%02x", (unsigned)encoded[i]);
    }
    puts("");
    return EXIT_SUCCESS;
}
