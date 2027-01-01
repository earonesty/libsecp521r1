/* Check the complete C field kernels on the basis of the coefficient
 * comparison in tools/check-arithmetic-bounds.py. No assembly or stubs. */
#include <assert.h>
#ifdef SECP521R1_FIELD_WIDE
#include "../src/field_wide.c"
enum { DIGITS = WIDE_LIMBS, RADIX_BITS = WIDE_BITS };
#else
#include "../src/field_portable.c"
enum { DIGITS = PACKED_LIMBS, RADIX_BITS = PACKED_BITS };
#endif

typedef unsigned __CPROVER_bitvector[544] natural;
extern unsigned nondet_index(void);

static natural read_fe(const fe *a) {
    natural value = 0;
#ifdef SECP521R1_FIELD_WIDE
    for (unsigned i = 0; i < WIDE_LIMBS; ++i) {
        value += (natural)a->limb[i] << (WIDE_BITS * i);
    }
#else
    for (unsigned i = 0; i < FE_LIMBS; ++i) {
        value |= (natural)a->limb[i] << (LIMB_BITS * i);
    }
#endif
    return value;
}

static fe basis(unsigned digit) {
    fe a = {{0}};
#ifdef SECP521R1_FIELD_WIDE
    a.limb[digit] = 1;
#else
    const unsigned offset = digit * RADIX_BITS;
    a.limb[offset / LIMB_BITS] = UINT32_C(1) << (offset % LIMB_BITS);
#endif
    return a;
}

/* The largest exponent here is 2*17*29 = 986, so one fold suffices. */
static natural weight(unsigned column) {
    const unsigned power = column * RADIX_BITS;
    return (natural)1 << (power >= 521 ? power - 521 : power);
}

void check_field_product(void) {
    const unsigned i = nondet_index(), j = nondet_index();
    __CPROVER_assume(i < DIGITS && j < DIGITS);
    fe a = basis(i), b = basis(j), product;
    fe_mul(&product, &a, &b);
    assert(read_fe(&product) == weight(i + j));
}

void check_field_square(void) {
    const unsigned i = nondet_index(), j = nondet_index();
    __CPROVER_assume(i < DIGITS && j < DIGITS);
    fe a = basis(i), b = basis(j), square;
    fe_add(&a, &a, &b);
    assert(read_fe(&a) == weight(i) + weight(j));
    fe_square(&square, &a);
    assert(read_fe(&square) == weight(2 * i) + 2 * weight(i + j) + weight(2 * j));
}

#ifdef SECP521R1_FIELD_WIDE
extern fe nondet_fe(void);

void check_wide_sums(void) {
    fe a = nondet_fe(), b = nondet_fe(), sum, diff;
    uint128 plus[WIDE_LIMBS], minus[WIDE_LIMBS];
    const uint64_t bound = UINT64_C(1) << 60;
    const uint64_t radix = UINT64_C(1) << WIDE_BITS;
    for (unsigned i = 0; i < WIDE_LIMBS; ++i) {
        __CPROVER_assume(a.limb[i] < bound && b.limb[i] < bound);
        const uint128 bias = i == WIDE_LIMBS - 1 ? radix / 2 - 1 : radix - 1;
        plus[i] = (uint128)a.limb[i] + b.limb[i];
        minus[i] = (uint128)a.limb[i] + 16 * bias - b.limb[i];
        assert(plus[i] <= UINT64_MAX && minus[i] <= UINT64_MAX);
    }

    fe_add(&sum, &a, &b);
    fe_sub(&diff, &a, &b);
    /* Route each carry independently to its successor; the carry out of
     * position eight has weight 2^522, congruent to two. */
    for (unsigned i = 0; i < WIDE_LIMBS; ++i) {
        const unsigned previous = i == 0 ? WIDE_LIMBS - 1 : i - 1;
        const unsigned weight = i == 0 ? 2 : 1;
        assert(sum.limb[i] == plus[i] % radix + weight * (plus[previous] / radix));
        assert(diff.limb[i] == minus[i] % radix + weight * (minus[previous] / radix));
        assert(sum.limb[i] < bound && diff.limb[i] < bound);
    }
}
#endif
