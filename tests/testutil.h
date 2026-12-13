#ifndef SECP521R1_TESTUTIL_H
#define SECP521R1_TESTUTIL_H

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

#endif
