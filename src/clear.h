#ifndef SECP521R1_CLEAR_H
#define SECP521R1_CLEAR_H

#include <stddef.h>
#include <string.h>

/* data points to a writable buffer of at least size bytes. */
static inline void secure_clear(void *data, size_t size) {
#if defined(__GNUC__)
    /* As in libsecp256k1, let the compiler optimize the stores while
     * making the cleared buffer observable to an opaque asm statement. */
    memset(data, 0, size);
    __asm__ __volatile__("" : : "r"(data) : "memory");
#else
    volatile unsigned char *bytes = data;

    while (size > 0) {
        *bytes++ = 0;
        --size;
    }
#endif
}

#endif
