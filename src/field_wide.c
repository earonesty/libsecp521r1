#include "field.h"

__extension__ typedef unsigned __int128 uint128;

enum { WIDE_LIMBS = 9, WIDE_BITS = 58, WIDE_TOP_BITS = 57, PACK_SHIFT = 64 - WIDE_BITS,
       PACKED_TOP_BITS = WIDE_TOP_BITS - (WIDE_LIMBS - 1) * PACK_SHIFT,
       PACKED_TOP_MASK = (1u << PACKED_TOP_BITS) - 1u };
static const uint64_t mask_limb = (UINT64_C(1) << WIDE_BITS) - 1;
static const uint64_t mask_top = (UINT64_C(1) << WIDE_TOP_BITS) - 1;

static uint64_t field_word(const fe *a, unsigned i) {
    return ((uint64_t)a->limb[2 * i + 1] << LIMB_BITS) | a->limb[2 * i];
}

static void write_field_word(fe *out, unsigned i, uint64_t word) {
    out->limb[2 * i] = (uint32_t)word;
    out->limb[2 * i + 1] = (uint32_t)(word >> LIMB_BITS);
}

static void unpack_wide(uint64_t out[WIDE_LIMBS], const fe *a) {
    uint64_t packed[WIDE_LIMBS];
    unsigned i;

    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        packed[i] = field_word(a, i);
    }
    packed[WIDE_LIMBS - 1] = a->limb[FE_LIMBS - 1];
    out[0] = packed[0] & mask_limb;
    for (i = 1; i < WIDE_LIMBS; ++i) {
        const unsigned shift = i * PACK_SHIFT;
        out[i] = ((packed[i - 1] >> (64 - shift)) | (packed[i] << shift)) & mask_limb;
    }
}

void fe_add(fe *out, const fe *a, const fe *b) {
    uint64_t words[WIDE_LIMBS - 1], all_ones = UINT64_MAX;
    uint128 carry = 0;
    uint32_t top, keep;
    unsigned i;

    /* The ordinary sum is at most 2p. Add its single top bit to the
     * lower 521 bits to produce a result no greater than p. */
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        carry += (uint128)field_word(a, i) + field_word(b, i);
        words[i] = (uint64_t)carry;
        carry >>= 64;
    }
    top = a->limb[FE_LIMBS - 1] + b->limb[FE_LIMBS - 1] + (uint32_t)carry;
    carry = top >> PACKED_TOP_BITS;
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        carry += words[i];
        words[i] = (uint64_t)carry;
        all_ones &= words[i];
        carry >>= 64;
    }
    top = (top & PACKED_TOP_MASK) + (uint32_t)carry;

    keep = ~limbs_mask((uint32_t)(all_ones == UINT64_MAX) & (uint32_t)(top == PACKED_TOP_MASK));
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        write_field_word(out, i, words[i] & (((uint64_t)keep << 32) | keep));
    }
    out->limb[FE_LIMBS - 1] = top & keep;
}

static uint64_t normalize_wide(uint64_t value[WIDE_LIMBS]) {
    uint64_t carry = 0;
    unsigned i;

    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        carry += value[i];
        value[i] = carry & mask_limb;
        carry >>= WIDE_BITS;
    }
    carry += value[WIDE_LIMBS - 1];
    value[WIDE_LIMBS - 1] = carry & mask_top;
    return carry >> WIDE_TOP_BITS;
}

static void reduce_wide(fe *out, const uint128 columns[WIDE_LIMBS]) {
    uint64_t value[WIDE_LIMBS], packed[WIDE_LIMBS - 1];
    uint64_t all_ones = UINT64_MAX, carry;
    uint32_t top;
    uint32_t keep;
    unsigned i;

    /* Split each column independently into three radix-2^58 digits.
     * Digits crossing limb nine acquire a factor of two modulo p. */
    value[0] = ((uint64_t)columns[0] & mask_limb) +
        2 * (((uint64_t)(columns[8] >> WIDE_BITS) & mask_limb) + (uint64_t)(columns[7] >> (2 * WIDE_BITS)));
    value[1] = ((uint64_t)columns[1] & mask_limb) +
        ((uint64_t)(columns[0] >> WIDE_BITS) & mask_limb) + 2 * (uint64_t)(columns[8] >> (2 * WIDE_BITS));
    for (i = 2; i < WIDE_LIMBS; ++i) {
        value[i] = ((uint64_t)columns[i] & mask_limb) +
            ((uint64_t)(columns[i - 1] >> WIDE_BITS) & mask_limb) +
            (uint64_t)(columns[i - 2] >> (2 * WIDE_BITS));
    }
    /* Each column fits in 121 bits, so its third digit is at most 31.
     * Normalizing these digits yields a carry of at most four. Add
     * that carry as the normalized digits are packed. */
    carry = normalize_wide(value);

    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        const unsigned shift = i * PACK_SHIFT;
        const uint64_t word = (value[i] >> shift) | (value[i + 1] << (WIDE_BITS - shift));

        packed[i] = word + carry;
        carry = (uint64_t)(packed[i] < carry);
        all_ones &= packed[i];
    }
    top = (uint32_t)(value[WIDE_LIMBS - 1] >> ((WIDE_LIMBS - 1) * PACK_SHIFT)) + (uint32_t)carry;
    /* A spill leaves a remainder below four. Correct it in the low
     * word. The modulus test only needs the words before this fixup. */
    packed[0] += top >> PACKED_TOP_BITS;
    keep = ~limbs_mask((uint32_t)(all_ones == UINT64_MAX) & (uint32_t)(top == PACKED_TOP_MASK));
    for (i = 0; i < WIDE_LIMBS - 1; ++i) {
        write_field_word(out, i, packed[i] & (((uint64_t)keep << 32) | keep));
    }
    out->limb[FE_LIMBS - 1] = (top & PACKED_TOP_MASK) & keep;
}

#include "field_wide_columns.inc"

void fe_mul(fe *out, const fe *a, const fe *b) {
    uint64_t x[WIDE_LIMBS], y[WIDE_LIMBS];
    uint128 columns[WIDE_LIMBS];

    unpack_wide(x, a);
    unpack_wide(y, b);
    wide_mul_columns(columns, x, y);
    reduce_wide(out, columns);
}

void fe_square(fe *out, const fe *a) {
    uint64_t x[WIDE_LIMBS];
    uint128 columns[WIDE_LIMBS];

    unpack_wide(x, a);
    wide_square_columns(columns, x);
    reduce_wide(out, columns);
}
