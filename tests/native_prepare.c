/* The field arithmetic is abstract. Check which table coordinate and
 * which inverse power feed every packed operand in the production loop. */
#include <assert.h>
#include "../src/group.c"

extern fe nondet_fe(void);
extern uint32_t nondet_limb(void);
static jacobian_window table[SECRET_POINT_ENTRIES];
static fe inverse_z, square, cube, x, y;
static unsigned products, exports;
static uint32_t expected[SECRET_POINT_ENTRIES][NATIVE_AFFINE_WORDS * 2];

static void same_field(const fe *a, const fe *b) {
    for (unsigned i = 0; i < FE_WIDE_LIMBS; ++i) {
        assert(a->limb[i] == b->limb[i]);
    }
}

void fe_square(fe *out, const fe *a) {
    assert(a == &inverse_z);
    *out = square = nondet_fe();
}

void fe_mul(fe *out, const fe *a, const fe *b) {
    if (products == 0) {
        same_field(a, &square);
        assert(b == &inverse_z);
        *out = cube = nondet_fe();
    } else {
        const unsigned row = (products - 1) / 2;
        assert(row < SECRET_POINT_ENTRIES && exports == 2 * row);
        if ((products & 1) == 1) {
            assert(a == &table[row].base.x);
            same_field(b, &square);
            *out = x = nondet_fe();
        } else {
            assert(a == &table[row].base.y);
            same_field(b, &cube);
            *out = y = nondet_fe();
        }
    }
    ++products;
}

void fe_export_words(uint32_t *words, const fe *a) {
    const unsigned row = exports / 2;
    const unsigned offset = (exports & 1) * (2 * NATIVE_FE_WORDS);
    assert(row < SECRET_POINT_ENTRIES && products == 2 * row + 3);
    same_field(a, (exports & 1) ? &y : &x);
    for (unsigned i = 0; i < FE_LIMBS; ++i) {
        words[i] = expected[row][offset + i] = nondet_limb();
    }
    ++exports;
}

void check_prepare(void) {
    uint64_t entries[SECRET_POINT_ENTRIES][NATIVE_AFFINE_WORDS];
    for (unsigned i = 0; i < SECRET_POINT_ENTRIES; ++i) {
        table[i].base.x = nondet_fe();
        table[i].base.y = nondet_fe();
    }
    inverse_z = nondet_fe();
    native_prepare(entries, table, &inverse_z);
    assert(exports == 2 * SECRET_POINT_ENTRIES && products == exports + 1);
    for (unsigned i = 0; i < SECRET_POINT_ENTRIES; ++i) {
        for (unsigned j = 0; j < NATIVE_AFFINE_WORDS; ++j) {
            assert((uint32_t)entries[i][j] == expected[i][2 * j]);
            assert((uint32_t)(entries[i][j] >> 32) == expected[i][2 * j + 1]);
        }
    }
}
