/* The production recoder must agree with the prefix integer at every row,
 * for arbitrary big-endian encodings of either supported length. */
#include <assert.h>
#include "../src/group.c"
#include "../src/scalar.c"

typedef unsigned __CPROVER_bitvector[672] coefficient;
extern uint8_t nondet_byte(void);

static void check_schedule(unsigned length) {
    uint8_t encoded[length];
    const unsigned bits = 8 * length - 7;
    const unsigned rows = (bits + SECRET_POINT_WIDTH - 1) / SECRET_POINT_WIDTH;
    const unsigned checked = secret_point_checked_windows(bits);
    coefficient value = 0, n = 0;
    for (unsigned i = 0; i < LIMB_COUNT; ++i) {
        n |= (coefficient)order.limb[i] << (i * LIMB_BITS);
    }
    assert(SECRET_POINT_WIDTH == 5 && SECRET_POINT_ENTRIES == 16);
    assert(n > ((coefficient)1 << 520) + 63);
    for (unsigned i = 0; i < length; ++i) {
        encoded[i] = nondet_byte();
        value = (value << 8) | encoded[i];
    }
    __CPROVER_assume(encoded[0] <= 1);
    assert(rows - checked == 104);
    for (unsigned row = rows; row > 0; --row) {
        uint32_t negative;
        const uint32_t index = secret_point_index(encoded, length, row, row == rows, &negative);
        assert(index < 16 && negative <= 1);
        const unsigned magnitude = 2 * index + 1;
        /* Use the prefix invariant as the induction hypothesis instead of
         * chaining 130 dependent additions through the SAT solver. */
        const coefficient before = row == rows ? 0 : (value >> (5 * row)) | 1;
        const coefficient doubled = before << 5;
        if (row != rows && row > checked) {
            /* The order and digit bounds rule out equal or opposite
             * operands at all incomplete-add positions. */
            assert(doubled >= 32);
            assert(doubled <= ((coefficient)1 << 520) + 32);
            assert((doubled & 31) == 0);
            assert(doubled + magnitude < n);
            assert(doubled > magnitude);
        }
        assert(!negative || doubled >= magnitude);
        const coefficient acc = negative ? doubled - magnitude : doubled + magnitude;
        assert(acc == ((value >> (5 * (row - 1))) | 1));
        if (row == 1) {
            /* Algebraic effect of the caller's parity correction. */
            assert(acc - ((value & 1) ^ 1) == value);
        }
    }
}

void check_plain_digits(void) {
    check_schedule(SCALAR_BYTES);
}

void check_blinded_digits(void) {
    check_schedule(SCALAR_BLINDED_BYTES);
}
