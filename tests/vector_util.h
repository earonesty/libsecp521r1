#ifndef SECP521R1_TEST_VECTOR_UTIL_H
#define SECP521R1_TEST_VECTOR_UTIL_H

#include <stddef.h>
#include <stdint.h>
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

static int vector_unhex(uint8_t *out, size_t capacity, const char *text) {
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

#endif
