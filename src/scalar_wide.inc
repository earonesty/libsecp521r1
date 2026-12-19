/* Native-word multiplication with the same R = 2^544 as the C99 backend. */
__extension__ typedef unsigned __int128 scalar_uint128;
enum { SCALAR_WIDE_WORDS = (LIMB_COUNT + 1) / 2, SCALAR_WIDE_BITS = 2 * LIMB_BITS };

static void scalar_unpack_wide(uint64_t out[SCALAR_WIDE_WORDS], const scalar *in) {
    unsigned i;

    for (i = 0; i < SCALAR_WIDE_WORDS - 1; ++i) {
        out[i] = in->limb[2 * i] | ((uint64_t)in->limb[2 * i + 1] << LIMB_BITS);
    }
    out[SCALAR_WIDE_WORDS - 1] = in->limb[LIMB_COUNT - 1];
}

static void scalar_montgomery_mul(scalar *out, const scalar *a, const scalar *b) {
    /* -n^(-1) mod 2^64. */
    const uint64_t inverse = UINT64_C(0x1d2f5ccd79a995c7);
    uint64_t x[SCALAR_WIDE_WORDS], y[SCALAR_WIDE_WORDS], modulus[SCALAR_WIDE_WORDS];
    uint64_t product[2 * SCALAR_WIDE_WORDS] = {0};
    uint64_t carry = 0;
    uint32_t quotient[LIMB_COUNT];
    unsigned i, j;

    scalar_unpack_wide(x, a);
    scalar_unpack_wide(y, b);
    scalar_unpack_wide(modulus, &order);
    for (i = 0; i < SCALAR_WIDE_WORDS; ++i) {
        scalar_uint128 acc = 0;

        /* A 64x64 product and two additional words fit in 128 bits. */
        for (j = 0; j < SCALAR_WIDE_WORDS; ++j) {
            acc += (scalar_uint128)x[i] * y[j] + product[i + j];
            product[i + j] = (uint64_t)acc;
            acc >>= SCALAR_WIDE_BITS;
        }
        product[i + SCALAR_WIDE_WORDS] = (uint64_t)acc;
    }
    for (i = 0; i < SCALAR_WIDE_WORDS; ++i) {
        uint64_t factor = product[i] * inverse;
        scalar_uint128 acc = 0;

        /* Eight 64-bit corrections followed by one 32-bit correction
         * cancel exactly 544 low bits. Keep the high half of the ninth
         * word, which is already part of the quotient. */
        if (i == SCALAR_WIDE_WORDS - 1) {
            factor &= UINT32_MAX;
        }
        for (j = 0; j < SCALAR_WIDE_WORDS; ++j) {
            acc += (scalar_uint128)factor * modulus[j] + product[i + j];
            product[i + j] = (uint64_t)acc;
            acc >>= SCALAR_WIDE_BITS;
        }
        acc += (scalar_uint128)product[i + SCALAR_WIDE_WORDS] + carry;
        product[i + SCALAR_WIDE_WORDS] = (uint64_t)acc;
        carry = (uint64_t)(acc >> SCALAR_WIDE_BITS);
    }
    /* The product and the correction are each below R*n. After
     * division by R the quotient is below 2n, fitting in 17 words. */
    for (i = 0; i < LIMB_COUNT; ++i) {
        const unsigned word = SCALAR_WIDE_WORDS - 1 + (i + 1) / 2;
        const unsigned shift = ((i + 1) % 2) * LIMB_BITS;

        quotient[i] = (uint32_t)(product[word] >> shift);
    }
    scalar_reduce_once(out, quotient);
    secure_clear(quotient, sizeof(quotient));
    secure_clear(product, sizeof(product));
    secure_clear(y, sizeof(y));
    secure_clear(x, sizeof(x));
}
