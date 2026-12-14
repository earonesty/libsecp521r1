#ifndef SECP521R1_TESTUTIL_H
#define SECP521R1_TESTUTIL_H

#include <stddef.h>
#include <stdint.h>

static inline void test_random_bytes(uint8_t *out, unsigned length, uint32_t *state) {
    unsigned i;

    /* Test-only xorshift32 using caller-provided seeds for reproducibility. */
    for (i = 0; i < length; ++i) {
        *state ^= *state << 13;
        *state ^= *state >> 17;
        *state ^= *state << 5;
        out[i] = (uint8_t)*state;
    }
}

/* Test callback that exercises both secret coordinates. */
static inline int test_ecdh_fold(uint8_t *out, size_t out_len, const uint8_t *x,
                                 const uint8_t *y, void *data) {
    size_t i;

    (void)data;
    for (i = 0; i < out_len; ++i) {
        out[i] = x[i] ^ y[i];
    }
    return 1;
}

#endif
