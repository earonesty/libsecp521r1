/* Check the native loop's memory and schedule independently of its
 * arithmetic. CBMC abstracts field operations by arbitrary outputs. */
#include <assert.h>
#include "../src/group.c"

extern _Bool nondet_bool(void);
extern fe nondet_fe(void);
extern uint32_t nondet_limb(void);

void fe_square(fe *out, const fe *a) {
    *out = nondet_fe();
}

void fe_mul(fe *out, const fe *a, const fe *b) {
    *out = nondet_fe();
}

void fe_negate(fe *out, const fe *a) {
    *out = nondet_fe();
}

void fe_select(fe *out, const fe *a, const fe *b, uint32_t flag) {
    *out = nondet_fe();
}

void fe_import_words(fe *out, const uint32_t *words) {
    *out = nondet_fe();
}

void fe_export_words(uint32_t *words, const fe *in) {
    for (unsigned i = 0; i < 17; ++i) {
        words[i] = nondet_limb();
    }
}

static unsigned doubles, additions;

static void check_accumulator(uint64_t *out, const uint64_t *in) {
    assert(out == in);
    assert(__CPROVER_r_ok(in, 27 * sizeof(*in)));
    assert(__CPROVER_w_ok(out, 27 * sizeof(*out)));
}

void secp521r1_x86_jdouble(uint64_t *out, const uint64_t *in) {
    check_accumulator(out, in);
    ++doubles;
}

void secp521r1_x86_jmixadd(uint64_t *out, const uint64_t *in, const uint64_t *affine) {
    check_accumulator(out, in);
    assert(!__CPROVER_same_object(out, affine));
    assert(__CPROVER_r_ok(affine, 18 * sizeof(*affine)));
    assert(doubles == 5);
    doubles = 0;
    ++additions;
}

void check_prefix(void) {
    jacobian_point acc;
    jacobian_window table[16];
    fe common_z, inverse_z;
    const unsigned length = nondet_bool() ? 66 : 82;
    uint8_t encoded[length];
    const unsigned bits = 8 * length - 7;
    const unsigned windows = (bits + SECRET_POINT_WIDTH - 1) / SECRET_POINT_WIDTH;
    jacobian_native_prefix(&acc, table, &common_z, &inverse_z, encoded, length,
                           windows, secret_point_checked_windows(bits));
    assert(additions == 103);
    assert(doubles == 0);
}
