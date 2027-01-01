/* CBMC harnesses for the wide C / System V assembly boundary. Include
 * group.c to exercise the same static functions as the production build. */
#include <assert.h>
#include "../src/group.c"

typedef unsigned __CPROVER_bitvector[576] integer;
static const integer prime = ((integer)1 << 521) - 1;

extern uint64_t nondet_word(void);
extern _Bool nondet_bool(void);

static fe arbitrary_field(void) {
    fe a;
    for (unsigned i = 0; i < FE_WIDE_LIMBS; ++i) {
        a.limb[i] = nondet_word();
        __CPROVER_assume(a.limb[i] < (UINT64_C(1) << 60));
    }
    return a;
}

/* The redundant limb sum is below 2^525. Folding once at bit 521
 * leaves a value below 2*p, so one subtraction suffices. */
static integer residue(const fe *a) {
    integer value = 0;
    for (unsigned i = 0; i < FE_WIDE_LIMBS; ++i) {
        value += (integer)a->limb[i] << (58 * i);
    }
    value = (value & prime) + (value >> 521);
    return value >= prime ? value - prime : value;
}

static integer read_words(const uint64_t *words) {
    integer value = 0;
    for (unsigned i = 0; i < 9; ++i) {
        value |= (integer)words[i] << (64 * i);
    }
    return value;
}

void check_pack(void) {
    fe a = arbitrary_field();
    uint64_t words[9];
    native_pack(words, &a);
    const integer value = residue(&a);
    assert(read_words(words) == value);
    assert(fe_is_zero(&a) == (value == 0));
}

static integer arbitrary_canonical(void) {
    integer value = 0;
    for (unsigned i = 0; i < 9; ++i) {
        value |= (integer)nondet_word() << (64 * i);
    }
    __CPROVER_assume(value < prime);
    return value;
}

static void write_words(uint64_t *words, integer value) {
    for (unsigned i = 0; i < 9; ++i) {
        words[i] = (uint64_t)(value >> (64 * i));
    }
}

static void check_limbs(const fe *a, integer value) {
    for (unsigned i = 0; i < 9; ++i) {
        assert(a->limb[i] == ((value >> (58 * i)) & (((integer)1 << 58) - 1)));
    }
}

/* Abstract assembly calls check the actual wrapper inputs before
 * returning arbitrary canonical words. Each harness runs independently. */
static integer expected_input, result;
static unsigned calls;

void secp521r1_x86_inverse(uint64_t *out, const uint64_t *in) {
    assert(out == in);
    assert(__CPROVER_w_ok(out, 9 * sizeof(*out)));
    assert(read_words(in) == (expected_input == 0 ? 1 : expected_input));
    write_words(out, result);
    ++calls;
}

void check_inverse(void) {
    fe a = arbitrary_field(), other;
    fe *out = nondet_bool() ? &a : &other;
    expected_input = residue(&a);
    result = arbitrary_canonical();
    fe_inverse(out, &a);
    assert(calls == 1);
    check_limbs(out, expected_input == 0 ? 0 : result);
}

static integer x, y, z;

void secp521r1_x86_jdouble(uint64_t *out, const uint64_t *in) {
    assert(out == in);
    assert(__CPROVER_w_ok(out, 27 * sizeof(*out)));
    assert(read_words(in) == x);
    assert(read_words(in + 9) == y);
    assert(read_words(in + 18) == z);
    assert(z != 0);
    /* A finite point of odd order doubles to another finite point. */
    x = arbitrary_canonical();
    y = arbitrary_canonical();
    z = arbitrary_canonical();
    __CPROVER_assume(z != 0);
    write_words(out, x);
    write_words(out + 9, y);
    write_words(out + 18, z);
    ++calls;
}

void check_double(void) {
    jacobian_point acc = {arbitrary_field(), arbitrary_field(), arbitrary_field()};
    jacobian_point finite = {arbitrary_field(), arbitrary_field(), arbitrary_field()};
    __CPROVER_assume(residue(&finite.z) != 0);
    const _Bool infinity = residue(&acc.z) == 0;
    x = infinity ? residue(&finite.x) : residue(&acc.x);
    y = infinity ? residue(&finite.y) : residue(&acc.y);
    z = infinity ? residue(&finite.z) : residue(&acc.z);
    jacobian_native_double_window(&acc, &finite);
    assert(calls == 5);
    check_limbs(&acc.x, infinity ? 1 : x);
    check_limbs(&acc.y, infinity ? 1 : y);
    check_limbs(&acc.z, infinity ? 0 : z);
}

void check_select(void) {
    uint64_t table[16][18], mask[16], operand[18];
    const _Bool negate = nondet_bool();
    for (unsigned i = 0; i < 16; ++i) {
        for (unsigned j = 0; j < 18; ++j) {
            table[i][j] = nondet_word();
        }
    }
    for (unsigned index = 0; index < 16; ++index) {
        const integer affine_x = read_words(table[index]);
        const integer affine_y = read_words(table[index] + 9);
        native_select(operand, mask, table, index, negate);
        assert(read_words(operand) == affine_x);
        /* For 0 < Y < p, flipping exactly 521 bits computes p - Y. */
        assert(read_words(operand + 9) == (negate ? (prime ^ affine_y) : affine_y));
    }
}

/* The first native digit uses the shared-Z table directly. The unchecked
 * table scan only consumes the base coordinates, never the cached double. */
extern unsigned nondet_index(void);
extern fe nondet_entry(void);
void check_first_entry(void) {
    jacobian_window table[SECRET_POINT_ENTRIES];
    jacobian_term first;
    const unsigned index = nondet_index();
    const fe selected_x = arbitrary_field(), selected_y = arbitrary_field();
    const fe common_z = arbitrary_field();
    __CPROVER_assume(index < SECRET_POINT_ENTRIES);
    for (unsigned i = 0; i < SECRET_POINT_ENTRIES; ++i) {
        table[i].base.x = i == index ? selected_x : nondet_entry();
        table[i].base.y = i == index ? selected_y : nondet_entry();
    }
    jacobian_select_table(&first, table, &common_z, index, 0);
    for (unsigned i = 0; i < FE_WIDE_LIMBS; ++i) {
        assert(first.base.p.x.limb[i] == selected_x.limb[i]);
        assert(first.base.p.y.limb[i] == selected_y.limb[i]);
        assert(first.base.p.z.limb[i] == common_z.limb[i]);
    }
}

/* Cut at the table scan's postcondition. The sign and packing proof
 * ranges over all redundant representatives of the selected coordinates. */
void check_first_sign(void) {
    jacobian_term first;
    const uint32_t negative = nondet_bool();
    first.base.p.x = arbitrary_field();
    first.base.p.y = arbitrary_field();
    first.base.p.z = arbitrary_field();
    const integer z0 = residue(&first.base.p.z);
    __CPROVER_assume(z0 != 0);
    const integer x0 = residue(&first.base.p.x);
    const integer y0 = residue(&first.base.p.y);
    __CPROVER_assume(y0 != 0);
    jacobian_sign(&first, negative, 0);
    uint64_t words[NATIVE_JACOBIAN_WORDS];
    native_pack_point(words, &first.base.p);
    assert(read_words(words) == x0);
    assert(read_words(words + 9) == (negative ? prime - y0 : y0));
    assert(read_words(words + 18) == z0);
    assert(read_words(words + 18) != 0);
}
