/* CBMC contracts for the final reductions in the C arithmetic kernels. */
#include <assert.h>
#include "../src/field_portable.c"
#include "../src/scalar.c"

typedef unsigned __CPROVER_bitvector[576] natural;
extern uint32_t nondet_u32(void);
extern uint64_t nondet_u64(void);

static natural read_limbs(const uint32_t words[LIMB_COUNT]) {
    natural value = 0;
    for (unsigned i = 0; i < LIMB_COUNT; ++i) {
        value |= (natural)words[i] << (LIMB_BITS * i);
    }
    return value;
}

void check_scalar_reduction(void) {
    scalar input, output;
    for (unsigned i = 0; i < LIMB_COUNT; ++i) {
        input.limb[i] = nondet_u32();
    }
    const natural n = read_limbs(order.limb);
    const natural value = read_limbs(input.limb);
    __CPROVER_assume(value < 2 * n);
    scalar_reduce_once(&output, input.limb);
    assert(read_limbs(output.limb) == (value >= n ? value - n : value));
}

void check_portable_reduction(void) {
    const natural p = ((natural)1 << 521) - 1;
    fe a;
    for (unsigned i = 0; i < FE_LIMBS; ++i) {
        a.limb[i] = nondet_u32();
    }
    const natural value = read_limbs(a.limb);
    __CPROVER_assume(value <= 2 * p);
    fe_reduce(&a);
    const natural once = value >= p ? value - p : value;
    assert(read_limbs(a.limb) == (once == p ? 0 : once));
}

void check_portable_pack(void) {
    fe a;
    uint32_t digits[PACKED_LIMBS];
    natural packed = 0;
    for (unsigned i = 0; i < FE_LIMBS; ++i) {
        a.limb[i] = nondet_u32();
    }
    pack(digits, &a);
    for (unsigned i = 0; i < PACKED_LIMBS; ++i) {
        assert(digits[i] < (1u << 29));
        packed |= (natural)digits[i] << (29 * i);
    }
    assert(packed == (read_limbs(a.limb) & (((natural)1 << 522) - 1)));
}

/* The last column starts at bit 493. Even 18 full 64-bit columns
 * fit in 576 bits. Bound each carry input by the kernel's worst case. */
void check_portable_unpack(void) {
    const natural p = ((natural)1 << 521) - 1;
    uint64_t columns[PACKED_LIMBS];
    natural value = 0;
    fe out;
    for (unsigned i = 0; i < PACKED_LIMBS; ++i) {
        columns[i] = nondet_u64();
        __CPROVER_assume(columns[i] <= 35 * (uint64_t)packed_mask * packed_mask);
        value += (natural)columns[i] << (29 * i);
    }
    unpack(&out, columns);
    const natural folded = (value & p) + (value >> 521);
    assert(read_limbs(out.limb) == (folded >= p ? folded - p : folded));
}
