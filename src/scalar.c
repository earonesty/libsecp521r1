#include "scalar.h"
#include "clear.h"

#ifdef SECP521R1_WIDE_SCALAR
#include "inverse_wide.h"
#endif

/* NIST SP 800-186, section 3.2.1.5. Limbs are little-endian. */
static const scalar order = {{
    0x91386409u, 0xbb6fb71eu, 0x899c47aeu, 0x3bb5c9b8u, 0xf709a5d0u, 0x7fcc0148u,
    0xbf2f966bu, 0x51868783u, 0xfffffffau, 0xffffffffu, 0xffffffffu, 0xffffffffu,
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu, 0x000001ffu
}};
static const scalar r_squared = {{
    0x61c64ca7u, 0x1163115au, 0x4374a642u, 0x18354a56u, 0x0791d9dcu, 0x5d4dd6d3u,
    0xd3402705u, 0x4fb35b72u, 0xb7756e3au, 0xcff3d142u, 0xa8e567bcu, 0x5bcc6d61u,
    0x492d0d45u, 0x2d8e03d1u, 0x8c44383du, 0x5b5a3afeu, 0x0000019au
}};
static const scalar high_threshold = {{
    0x489c3205u, 0x5db7db8fu, 0x44ce23d7u, 0x1ddae4dcu, 0x7b84d2e8u, 0xbfe600a4u,
    0xdf97cb35u, 0x28c343c1u, 0xfffffffdu, 0xffffffffu, 0xffffffffu, 0xffffffffu,
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu, 0x000000ffu
}};
/* Ordinary representatives, used when crossing the Montgomery boundary. */
static const scalar zero = {{0}};
static const scalar one = {{1}};
/* Reduce a value below 2n, which is strictly below the limb radix R. */
static void scalar_reduce_once(scalar *out, const uint32_t *a) {
    scalar reduced;
    uint32_t borrow = limbs_sub(reduced.limb, a, order.limb);

    limbs_select(out->limb, reduced.limb, a, borrow);
}

#ifdef SECP521R1_WIDE_SCALAR
#include "scalar_wide.inc"
#else
/* -n^(-1) mod 2^32. */
static const uint32_t montgomery_factor = 0x79a995c7u;

/* Compute a*b/R mod n with a < R and b < n. This also permits conversion
 * of an unreduced, 528-bit input by passing R^2 mod n as b. */
static void scalar_montgomery_mul(scalar *out, const scalar *a, const scalar *b) {
    uint32_t product[2 * LIMB_COUNT];
    uint32_t carry = 0;
    unsigned i, j;

    limbs_mul(product, a->limb, b->limb);
    for (i = 0; i < LIMB_COUNT; ++i) {
        const uint32_t factor = product[i] * montgomery_factor;
        uint64_t acc = 0;

        /* Adding factor*n zeroes word i. A carry beyond this row ends
         * in the highest word touched by the next iteration. */
        for (j = 0; j < LIMB_COUNT; ++j) {
            acc += (uint64_t)factor * order.limb[j] + product[i + j];
            product[i + j] = (uint32_t)acc;
            acc >>= LIMB_BITS;
        }
        acc += (uint64_t)product[i + LIMB_COUNT] + carry;
        product[i + LIMB_COUNT] = (uint32_t)acc;
        carry = (uint32_t)(acc >> LIMB_BITS);
    }

    /* a*b < R*n and the sum of the correction rows is < R*n.
     * Consequently, the high half is < 2n and the final carry is zero. */
    scalar_reduce_once(out, product + LIMB_COUNT);
}
#endif

void scalar_mul(scalar *out, const scalar *a, const scalar *b) {
    scalar_montgomery_mul(out, a, b);
}

uint32_t scalar_decode_reduce_check(scalar *out, const uint8_t bytes[SCALAR_BYTES]) {
    scalar raw, difference;
    uint32_t valid;

    limbs_decode(raw.limb, bytes);
    valid = limbs_sub(difference.limb, raw.limb, order.limb);
    scalar_montgomery_mul(out, &raw, &r_squared);
    return valid;
}

uint32_t scalar_decode(scalar *out, const uint8_t bytes[SCALAR_BYTES]) {
    const uint32_t valid = scalar_decode_reduce_check(out, bytes);

    scalar_select(out, &zero, out, valid);
    return valid;
}

void scalar_decode_reduce(scalar *out, const uint8_t bytes[SCALAR_BYTES]) {
    scalar raw;

    limbs_decode(raw.limb, bytes);
    scalar_montgomery_mul(out, &raw, &r_squared);
}

void scalar_encode(uint8_t bytes[SCALAR_BYTES], const scalar *a) {
    scalar raw;

    scalar_montgomery_mul(&raw, a, &one);
    limbs_encode(bytes, raw.limb);
}

void scalar_encode_plus_order(uint8_t bytes[SCALAR_BYTES], const scalar *a) {
    scalar raw;

    scalar_montgomery_mul(&raw, a, &one);
    limbs_add(raw.limb, raw.limb, order.limb, UINT32_MAX);
    limbs_encode(bytes, raw.limb);
}

void scalar_encode_blinded(uint8_t bytes[SCALAR_BLINDED_BYTES], const scalar *a,
                           const uint8_t blind[SCALAR_BLIND_BYTES]) {
    enum { BLIND_LIMBS = SCALAR_BLIND_BYTES / 4 };
    scalar raw;
    uint32_t wide[LIMB_COUNT + BLIND_LIMBS];
    unsigned i, j;

    scalar_montgomery_mul(&raw, a, &one);
    for (i = 0; i < LIMB_COUNT; ++i) {
        wide[i] = raw.limb[i];
    }
    for (i = 0; i < BLIND_LIMBS; ++i) {
        const uint8_t *word = blind + SCALAR_BLIND_BYTES - 4 * (i + 1);
        const uint32_t digit = ((uint32_t)word[0] << 24) | ((uint32_t)word[1] << 16) |
                               ((uint32_t)word[2] << 8) | word[3];
        uint64_t carry = 0;

        for (j = 0; j < LIMB_COUNT; ++j) {
            carry += (uint64_t)digit * order.limb[j] + wide[i + j];
            wide[i + j] = (uint32_t)carry;
            carry >>= LIMB_BITS;
        }
        wide[i + LIMB_COUNT] = (uint32_t)carry;
    }
    /* a + blind*n < 2^649. The two unused high bytes remain zero. */
    for (i = 0; i < SCALAR_BLINDED_BYTES; ++i) {
        bytes[SCALAR_BLINDED_BYTES - 1 - i] = (uint8_t)(wide[i / 4] >> (8 * (i % 4)));
    }
    secure_clear(&raw, sizeof(raw));
    secure_clear(wide, sizeof(wide));
}

void scalar_add(scalar *out, const scalar *a, const scalar *b) {
    scalar sum;

    limbs_add(sum.limb, a->limb, b->limb, UINT32_MAX);
    scalar_reduce_once(out, sum.limb);
}

void scalar_sub(scalar *out, const scalar *a, const scalar *b) {
    uint32_t borrow = limbs_sub(out->limb, a->limb, b->limb);

    limbs_add(out->limb, out->limb, order.limb, limbs_mask(borrow));
}

void scalar_negate(scalar *out, const scalar *a) {
    scalar_sub(out, &zero, a);
}

void scalar_inverse(scalar *out, const scalar *a) {
#ifdef SECP521R1_WIDE_SCALAR
    scalar raw;

    scalar_montgomery_mul(&raw, a, &one);
    inverse_wide(raw.limb, raw.limb, order.limb, UINT64_C(0x22d0a33286566a39));
    scalar_montgomery_mul(out, &raw, &r_squared);
    secure_clear(&raw, sizeof(raw));
#else
    scalar powers[15], value = *a;
    scalar exponent = order;
    unsigned bit = 520, i;

    /* n is prime. Raise a to the fixed exponent n-2, starting from its
     * leading one, then processing one nibble at a time. Branches and
     * table indices depend only on the public exponent. */
    exponent.limb[0] -= 2u;
    powers[0] = *a;
    for (i = 1; i < sizeof(powers) / sizeof(powers[0]); ++i) {
        scalar_mul(&powers[i], &powers[i - 1], a);
    }
    while (bit > 0) {
        unsigned digit;

        bit -= 4;
        digit = (exponent.limb[bit / LIMB_BITS] >> (bit % LIMB_BITS)) & 15u;
        for (i = 0; i < 4; ++i) {
            scalar_mul(&value, &value, &value);
        }
        if (digit != 0) {
            scalar_mul(&value, &value, &powers[digit - 1]);
        }
    }
    *out = value;
    secure_clear(&value, sizeof(value));
    secure_clear(powers, sizeof(powers));
#endif
}

static void scalar_shift_right_one(scalar *value) {
    uint32_t high_bit = 0;
    unsigned i;

    for (i = LIMB_COUNT; i != 0; --i) {
        const uint32_t word = value->limb[i - 1];

        value->limb[i - 1] = (word >> 1) | high_bit;
        high_bit = word << (LIMB_BITS - 1);
    }
}

static void scalar_strip_even_var(scalar *value, scalar *coefficient) {
    while ((value->limb[0] & 1u) == 0) {
        scalar_shift_right_one(value);
        /* Adding the odd modulus makes an odd numerator even. The sum
         * is below 2n and fits in the limb radix. */
        if ((coefficient->limb[0] & 1u) != 0) {
            limbs_add(coefficient->limb, coefficient->limb, order.limb, UINT32_MAX);
        }
        scalar_shift_right_one(coefficient);
    }
}

static int scalar_compare_var(const scalar *a, const scalar *b) {
    unsigned i;

    for (i = LIMB_COUNT; i != 0; --i) {
        const uint32_t x = a->limb[i - 1], y = b->limb[i - 1];

        if (x != y) {
            return x < y ? -1 : 1;
        }
    }
    return 0;
}

void scalar_inverse_binary_var(scalar *out, const scalar *a) {
    scalar u = *a, v = order;
    scalar x = r_squared, y = zero;

    /* Binary extended GCD on t = aR mod n, starting with (u,v) = (t,n).
     * Maintain t*x = R^2*u and t*y = R^2*v modulo n. Each subtraction
     * reduces the larger odd value. At u=0, v=gcd(t,n)=1 for nonzero t,
     * so y is the Montgomery representative of the inverse. */
    while (!scalar_is_zero(&u)) {
        scalar_strip_even_var(&u, &x);
        scalar_strip_even_var(&v, &y);
        if (scalar_compare_var(&u, &v) >= 0) {
            limbs_sub(u.limb, u.limb, v.limb);
            scalar_sub(&x, &x, &y);
        } else {
            limbs_sub(v.limb, v.limb, u.limb);
            scalar_sub(&y, &y, &x);
        }
    }
    *out = y;
}

void scalar_inverse_var(scalar *out, const scalar *a) {
#ifdef SECP521R1_WIDE_SCALAR
    scalar_inverse(out, a);
#else
    scalar_inverse_binary_var(out, a);
#endif
}

uint32_t scalar_equal(const scalar *a, const scalar *b) {
    return limbs_equal(a->limb, b->limb);
}

uint32_t scalar_is_zero(const scalar *a) {
    return scalar_equal(a, &zero);
}

uint32_t scalar_is_high(const scalar *a) {
    scalar raw, difference;

    scalar_montgomery_mul(&raw, a, &one);
    return limbs_sub(difference.limb, raw.limb, high_threshold.limb) ^ 1u;
}

void scalar_select(scalar *out, const scalar *a, const scalar *b, uint32_t flag) {
    limbs_select(out->limb, a->limb, b->limb, flag);
}
