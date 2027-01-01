/* CBMC checks the carry routing of the wide backend for every possible
 * 128-bit column. The reference sums use 640 bits (highest input bit
 * 8*58+127, with ample space for all carries). */
#include <assert.h>
#include "../src/field_wide.c"

typedef unsigned __CPROVER_bitvector[640] natural;
extern uint128 nondet_column(void);

void check_wide_reduction(void) {
    uint128 columns[WIDE_LIMBS];
    fe out;
    natural value = 0, reduced = 0;
    for (unsigned i = 0; i < WIDE_LIMBS; ++i) {
        columns[i] = nondet_column();
        value += (natural)columns[i] << (58 * i);
    }
    reduce_wide(&out, columns);
    for (unsigned i = 0; i < WIDE_LIMBS; ++i) {
        assert(out.limb[i] < (UINT64_C(1) << 60));
        reduced += (natural)out.limb[i] << (58 * i);
    }
    /* Only the final two columns extend beyond bit 521. Every multiple
     * of 2^522 contributed by those columns folds into two units. */
    const natural wraps = (natural)(columns[7] >> 116) + (columns[8] >> 58);
    assert(value + 2 * wraps == reduced + (wraps << 522));
}
