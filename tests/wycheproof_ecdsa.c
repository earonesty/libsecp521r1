#include "secp521r1.h"
#include "vector_util.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>

static int run_vectors(FILE *input, int der) {
    char line[9000], result[16], key_hex[267], msg_hex[41], sig_hex[8475], extra[2];
    unsigned id, reject_encoding, valid = 0, invalid = 0;

    while (fgets(line, sizeof(line), input) != NULL) {
        uint8_t pub[SECP521R1_UNCOMPRESSED_BYTES], msg[20], sig[4237];
        uint8_t digest[SECP521R1_SHA512_BYTES];
        secp521r1_pubkey key;
        secp521r1_ecdsa_signature parsed;
        unsigned digest_size;
        int msg_len, sig_len, passed, decoded;

        if (line[0] == '#') {
            continue;
        }
        if (sscanf(line, "%u %15s %u %266s %40s %8474s %1s", &id, result, &reject_encoding, key_hex,
                   msg_hex, sig_hex, extra) != 6 ||
            vector_unhex(pub, sizeof(pub), key_hex) != SECP521R1_UNCOMPRESSED_BYTES ||
            !secp521r1_ec_pubkey_parse(&key, pub, sizeof(pub))) {
            return 0;
        }
        msg_len = vector_unhex(msg, sizeof(msg), msg_hex);
        sig_len = vector_unhex(sig, sizeof(sig), sig_hex);
        if (msg_len < 0 || sig_len < 0 ||
            !EVP_Digest(msg, (size_t)msg_len, digest, &digest_size, EVP_sha512(), NULL) ||
            digest_size != sizeof(digest)) {
            return 0;
        }
        if (der) {
            decoded = secp521r1_ecdsa_signature_parse_der(&parsed, sig, (size_t)sig_len);
            if (decoded) {
                uint8_t round_trip[SECP521R1_DER_SIGNATURE_MAX_BYTES];
                size_t size = sizeof(round_trip);
                if (!secp521r1_ecdsa_signature_serialize_der(round_trip, &size, &parsed) ||
                    size != (size_t)sig_len || memcmp(round_trip, sig, size) != 0) {
                    fprintf(stderr, "Accepted noncanonical DER at Wycheproof record %u\n", id);
                    return 0;
                }
            }
        } else {
            decoded = sig_len == SECP521R1_COMPACT_SIGNATURE_BYTES &&
                secp521r1_ecdsa_signature_parse_compact(&parsed, sig);
        }
        if (decoded && reject_encoding) {
            fprintf(stderr, "Accepted invalid signature encoding at Wycheproof record %u\n", id);
            return 0;
        }
        if (decoded) {
            secp521r1_ecdsa_signature_normalize(&parsed, &parsed);
        }
        passed = decoded && secp521r1_ecdsa_verify_sha512(&parsed, digest, &key);
        if (strcmp(result, "valid") == 0 && passed) {
            ++valid;
        } else if (strcmp(result, "invalid") == 0 && !passed) {
            ++invalid;
        } else {
            fprintf(stderr, "Wrong verification result at Wycheproof record %u\n", id);
            return 0;
        }
    }
    printf("Wycheproof P-521 %s ECDSA: %u valid, %u rejected\n", der ? "DER" : "compact", valid, invalid);
    return !ferror(input) && (der ? valid == 232 && invalid == 310 : valid == 231 && invalid == 87);
}

int main(int argc, char **argv) {
    FILE *input;
    int passed;

    if (argc != 3 || (strcmp(argv[1], "der") != 0 && strcmp(argv[1], "compact") != 0) ||
        (input = fopen(argv[2], "r")) == NULL) {
        fputs("Provide the Wycheproof format and its fixture path\n", stderr);
        return EXIT_FAILURE;
    }
    passed = run_vectors(input, strcmp(argv[1], "der") == 0);
    fclose(input);
    return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
