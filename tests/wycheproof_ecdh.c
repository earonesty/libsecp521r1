#include "secp521r1.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int nibble(char digit) {
    if (digit >= '0' && digit <= '9') {
        return digit - '0';
    }
    if (digit >= 'a' && digit <= 'f') {
        return digit - 'a' + 10;
    }
    return -1;
}

static int unhex(uint8_t *out, size_t capacity, const char *text) {
    size_t len = strlen(text), i;

    if (strcmp(text, "-") == 0) {
        return 0;
    }
    if (len % 2u != 0 || len / 2u > capacity) {
        return -1;
    }
    for (i = 0; i < len / 2u; ++i) {
        int high = nibble(text[2 * i]);
        int low = nibble(text[2 * i + 1]);
        if (high < 0 || low < 0) {
            return -1;
        }
        out[i] = (uint8_t)(16 * high + low);
    }
    return (int)(len / 2u);
}

static int run_vectors(FILE *input) {
    char line[640], result[16], public_hex[267], private_hex[133], shared_hex[133], extra[2];
    unsigned id = 0, valid = 0, acceptable = 0, invalid = 0;

    while (fgets(line, sizeof(line), input) != NULL) {
        uint8_t encoded[SECP521R1_UNCOMPRESSED_BYTES], key[SECP521R1_SECKEY_BYTES];
        uint8_t expected[SECP521R1_ECDH_BYTES], actual[SECP521R1_ECDH_BYTES];
        secp521r1_pubkey peer;
        int length, secret_length;

        if (line[0] == '#') {
            continue;
        }
        if (sscanf(line, "%u %15s %266s %132s %132s %1s", &id, result, public_hex,
                   private_hex, shared_hex, extra) != 5) {
            return 0;
        }
        length = unhex(encoded, sizeof(encoded), public_hex);
        secret_length = unhex(expected, sizeof(expected), shared_hex);
        if (length < 0 || secret_length < 0 ||
            unhex(key, sizeof(key), private_hex) != SECP521R1_SECKEY_BYTES) {
            fprintf(stderr, "Malformed Wycheproof EC-point record %u\n", id);
            return 0;
        }
        if (strcmp(result, "invalid") == 0) {
            if (secp521r1_ec_pubkey_parse(&peer, encoded, (size_t)length)) {
                fprintf(stderr, "Accepted invalid Wycheproof EC-point record %u\n", id);
                return 0;
            }
            ++invalid;
        } else {
            if ((!secp521r1_ec_pubkey_parse(&peer, encoded, (size_t)length)) ||
                !secp521r1_ecdh_raw(actual, &peer, key) || secret_length != SECP521R1_ECDH_BYTES ||
                memcmp(actual, expected, sizeof(actual)) != 0) {
                fprintf(stderr, "Wycheproof shared secret mismatch at record %u\n", id);
                return 0;
            }
            if (strcmp(result, "valid") == 0) {
                ++valid;
            } else if (strcmp(result, "acceptable") == 0) {
                ++acceptable;
            } else {
                return 0;
            }
        }
    }
    printf("Wycheproof P-521 ECDH: %u valid, %u acceptable, %u rejected\n", valid, acceptable, invalid);
    return !ferror(input) && valid == 632 && acceptable == 1 && invalid == 28;
}

int main(int argc, char **argv) {
    FILE *input;
    int passed;

    if (argc != 2 || (input = fopen(argv[1], "r")) == NULL) {
        fputs("Provide the Wycheproof ECDH fixture path\n", stderr);
        return EXIT_FAILURE;
    }
    passed = run_vectors(input);
    fclose(input);
    return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
