#ifndef SECP521R1_CLEAR_H
#define SECP521R1_CLEAR_H

#include <stddef.h>

static inline void secure_clear(void *data, size_t size) {
    volatile unsigned char *bytes = data;

    while (size > 0) {
        *bytes++ = 0;
        --size;
    }
}

#endif
