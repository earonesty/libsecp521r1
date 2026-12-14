#include <cpuid.h>

/* The vendored routines use fully reduced, little-endian 64-bit words. */
enum { NATIVE_FE_WORDS = 9, NATIVE_AFFINE_WORDS = 18, NATIVE_JACOBIAN_WORDS = 27 };

void secp521r1_x86_jdouble(uint64_t out[NATIVE_JACOBIAN_WORDS],
                           const uint64_t in[NATIVE_JACOBIAN_WORDS]);
void secp521r1_x86_jmixadd(uint64_t out[NATIVE_JACOBIAN_WORDS],
                           const uint64_t in[NATIVE_JACOBIAN_WORDS],
                           const uint64_t affine[NATIVE_AFFINE_WORDS]);

static int jacobian_native_available(void) {
    unsigned eax, ebx, ecx, edx;
    const unsigned required = bit_BMI2 | bit_ADX;

    return __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) && (ebx & required) == required;
}

static void native_pack(uint64_t out[NATIVE_FE_WORDS], const fe *in) {
    uint32_t words[FE_LIMBS];
    unsigned i;

    fe_export_words(words, in);
    for (i = 0; i < NATIVE_FE_WORDS - 1; ++i) {
        out[i] = words[2 * i] | ((uint64_t)words[2 * i + 1] << 32);
    }
    out[NATIVE_FE_WORDS - 1] = words[FE_LIMBS - 1];
    secure_clear(words, sizeof(words));
}

static void native_unpack(fe *out, const uint64_t in[NATIVE_FE_WORDS]) {
    uint32_t words[FE_LIMBS];
    unsigned i;

    for (i = 0; i < NATIVE_FE_WORDS - 1; ++i) {
        words[2 * i] = (uint32_t)in[i];
        words[2 * i + 1] = (uint32_t)(in[i] >> 32);
    }
    words[FE_LIMBS - 1] = (uint32_t)in[NATIVE_FE_WORDS - 1];
    fe_import_words(out, words);
    secure_clear(words, sizeof(words));
}

static void native_pack_point(uint64_t out[NATIVE_JACOBIAN_WORDS], const jacobian_point *in) {
    native_pack(out, &in->x);
    native_pack(out + NATIVE_FE_WORDS, &in->y);
    native_pack(out + NATIVE_AFFINE_WORDS, &in->z);
}

static void native_unpack_point(jacobian_point *out, const uint64_t in[NATIVE_JACOBIAN_WORDS]) {
    native_unpack(&out->x, in);
    native_unpack(&out->y, in + NATIVE_FE_WORDS);
    native_unpack(&out->z, in + NATIVE_AFFINE_WORDS);
}

static void native_double_words(uint64_t words[NATIVE_JACOBIAN_WORDS]) {
    unsigned i;

    for (i = 0; i < SECRET_POINT_WIDTH; ++i) {
        secp521r1_x86_jdouble(words, words);
    }
}

static void jacobian_native_double_window(jacobian_point *acc, const jacobian_point *finite) {
    const jacobian_point infinity_point = {{{1}}, {{1}}, {{0}}};
    const uint32_t infinity = fe_is_zero(&acc->z);
    uint64_t words[NATIVE_JACOBIAN_WORDS];

    /* The native routine requires nonzero Z. The selected table entry
     * is finite and serves as a substitute for all five doublings. */
    jacobian_select(acc, acc, finite, infinity);
    native_pack_point(words, acc);
    native_double_words(words);
    native_unpack_point(acc, words);
    jacobian_select(acc, acc, &infinity_point, infinity);
    secure_clear(words, sizeof(words));
}

static void native_prepare(uint64_t entries[SECRET_POINT_ENTRIES][NATIVE_AFFINE_WORDS],
                           const jacobian_window table[SECRET_POINT_ENTRIES], const fe *inverse_z) {
    fe inverse_z2, inverse_z3, x, y;
    unsigned i;

    fe_square(&inverse_z2, inverse_z);
    fe_mul(&inverse_z3, &inverse_z2, inverse_z);
    for (i = 0; i < SECRET_POINT_ENTRIES; ++i) {
        fe_mul(&x, &table[i].base.x, &inverse_z2);
        fe_mul(&y, &table[i].base.y, &inverse_z3);
        native_pack(entries[i], &x);
        native_pack(entries[i] + NATIVE_FE_WORDS, &y);
    }
    secure_clear(&inverse_z2, sizeof(inverse_z2));
    secure_clear(&inverse_z3, sizeof(inverse_z3));
    secure_clear(&x, sizeof(x));
    secure_clear(&y, sizeof(y));
}

static void native_select(uint64_t out[NATIVE_AFFINE_WORDS], uint64_t mask[SECRET_POINT_ENTRIES],
                          uint64_t table[SECRET_POINT_ENTRIES][NATIVE_AFFINE_WORDS],
                          uint32_t digit, uint32_t negate) {
    const uint64_t negative = (uint64_t)0 - negate;
    unsigned i, j;

    for (i = 0; i < SECRET_POINT_ENTRIES; ++i) {
        mask[i] = UINT64_C(0x100000001) * limbs_mask(point_digit_equal(digit, i));
    }
    for (j = 0; j < NATIVE_AFFINE_WORDS; ++j) {
        uint64_t selected = 0;

        for (i = 0; i < SECRET_POINT_ENTRIES; ++i) {
            selected |= table[i][j] & mask[i];
        }
        out[j] = selected;
    }
    /* Every affine entry has nonzero Y because the group has odd prime
     * order. Complementing the 521 bits gives the reduced value p-Y. */
    for (j = NATIVE_FE_WORDS; j < NATIVE_AFFINE_WORDS - 1; ++j) {
        out[j] ^= negative;
    }
    out[NATIVE_AFFINE_WORDS - 1] ^= negative & UINT64_C(0x1ff);
}

static void jacobian_native_prefix(jacobian_point *acc,
                                   const jacobian_window table[SECRET_POINT_ENTRIES],
                                   const fe *common_z, const fe *inverse_z,
                                   const uint8_t *encoded, unsigned length,
                                   unsigned row, unsigned checked_windows) {
    uint64_t entries[SECRET_POINT_ENTRIES][NATIVE_AFFINE_WORDS];
    uint64_t words[NATIVE_JACOBIAN_WORDS], operand[NATIVE_AFFINE_WORDS], mask[SECRET_POINT_ENTRIES];
    jacobian_term first;
    uint32_t negate, index;

    /* Start at the original projective scale. The affine table supplies
     * subsequent terms without removing the accumulator's blinding. */
    index = secret_point_index(encoded, length, row, 1, &negate);
    jacobian_select_table(&first, table, common_z, index, 0);
    jacobian_sign(&first, negate, 0);
    native_pack_point(words, &first.base.p);
    native_prepare(entries, table, inverse_z);

    /* Only run incomplete mixed addition in the windows whose public
     * position rules out infinity, equal points and opposite points. */
    for (--row; row > checked_windows; --row) {
        index = secret_point_index(encoded, length, row, 0, &negate);
        native_select(operand, mask, entries, index, negate);
        native_double_words(words);
        secp521r1_x86_jmixadd(words, words, operand);
    }
    native_unpack_point(acc, words);
    secure_clear(entries, sizeof(entries));
    secure_clear(words, sizeof(words));
    secure_clear(operand, sizeof(operand));
    secure_clear(mask, sizeof(mask));
    secure_clear(&first, sizeof(first));
}
