/* tools/check-montgomery.py supplies the C statements for the selected backend. */
#include <assert.h>
#include "../src/scalar.c"
#include "schedule.inc"

typedef unsigned __CPROVER_bitvector[130] exact;
extern unsigned nondet_index(void);
extern word nondet_word(void);
extern accumulator nondet_product(void);

void check_cells(void) {
    const unsigned i = nondet_index(), j = nondet_index();
    __CPROVER_assume(i < COUNT && j < COUNT);
    const unsigned bits = sizeof(word) * 8;
    const word max = ~(word)0;
    const word digit = nondet_word(), incoming = nondet_word();
    /* A widened word product lies in this interval. Independent terms
     * also cover the constant-modulus correction and the short last row. */
    const accumulator term = nondet_product();
    __CPROVER_assume(term <= (accumulator)max * max);
    const exact total = (exact)term + digit + incoming;
    word product[2 * COUNT];
    accumulator acc = incoming;
    product[i + j] = digit;
    MULTIPLY_CELL();
    assert(acc <= max);
    assert(((exact)acc << bits) + product[i + j] == total);

    acc = incoming;
    product[i + j] = digit;
    CORRECT_CELL();
    assert(acc <= max);
    assert(((exact)acc << bits) + product[i + j] == total);

    const word row_carry = (word)acc;
    word carry = nondet_word();
    __CPROVER_assume(carry <= 1);
    const word flag = carry;
    product[i + COUNT] = digit;
    CORRECT_TAIL();
    assert(carry <= 1);
    assert(((exact)carry << bits) + product[i + COUNT] == (exact)row_carry + digit + flag);
}

void check_factor(void) {
    DECLARE_INVERSE
    for (unsigned i = 0; i < COUNT; ++i) {
        const word wrapped = nondet_word();
        FACTOR_CODE
        const unsigned width = i == COUNT - 1 ? 32 : sizeof(word) * 8;
        const word mask = (word)(((exact)1 << width) - 1);
        assert(factor == (wrapped & mask));
    }
    word low = order.limb[0];
#ifdef SECP521R1_WIDE_SCALAR
    low |= (word)order.limb[1] << LIMB_BITS;
#endif
    assert((word)(low * INVERSE + 1u) == 0);
}

void check_quotient(void) {
    unsigned i;
    word product[2 * COUNT];
    typedef unsigned __CPROVER_bitvector[1152] integer;
#ifdef SECP521R1_WIDE_SCALAR
    scalar input;
    integer original = 0, unpacked = 0;
    for (i = 0; i < LIMB_COUNT; ++i) {
        input.limb[i] = nondet_word();
        original |= (integer)input.limb[i] << (32 * i);
    }
    scalar_unpack_wide(product, &input);
    for (i = 0; i < COUNT; ++i) {
        unpacked |= (integer)product[i] << (64 * i);
    }
    assert(unpacked == original);
#endif
    integer value = 0;
    for (i = 0; i < 2 * COUNT; ++i) {
        product[i] = nondet_word();
        value |= (integer)product[i] << (i * sizeof(word) * 8);
    }
    EXTRACT
    for (i = 0; i < LIMB_COUNT; ++i) {
        assert(quotient[i] == (uint32_t)(value >> (544 + 32 * i)));
    }
}
