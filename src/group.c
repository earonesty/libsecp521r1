#include "group.h"
#include "clear.h"

const point point_infinity = { {{0}}, {{1}}, {{0}} };

/* The shared middle terms in Renes-Costello-Batina algorithms 4 and 6. */
typedef struct {
    fe plus, minus, u, v;
} addition_terms;

typedef struct {
    fe x, y;
} generator_affine;

#ifdef SECP521R1_TEST_EXHAUSTIVE
#include "group_order7.inc"
#else
#include "group_p521.inc"
#endif

static void fe_triple(fe *out, const fe *a) {
    fe twice;

    fe_scale_pow2(&twice, a, 1);
    fe_add(out, &twice, a);
}

static void point_addition_terms(addition_terms *terms, const fe *xx, const fe *yy,
                                 const fe *zz, const fe *xz) {
    fe triple_z, t;

    fe_mul(&t, &curve_b, zz);
    fe_sub(&t, xz, &t);
    fe_triple(&t, &t);
    fe_add(&terms->plus, yy, &t);
    fe_sub(&terms->minus, yy, &t);

    fe_triple(&triple_z, zz);
    fe_mul(&t, &curve_b, xz);
    fe_sub(&t, &t, xx);
    fe_sub(&t, &t, &triple_z);
    fe_triple(&terms->v, &t);
    fe_triple(&t, xx);
    fe_sub(&terms->u, &t, &triple_z);
}

static void point_sum_xy(point *out, const addition_terms *terms, const fe *xy, const fe *yz) {
    fe t;

    fe_mul(&out->x, xy, &terms->plus);
    fe_mul(&t, yz, &terms->v);
    fe_sub(&out->x, &out->x, &t);
    fe_mul(&out->y, &terms->plus, &terms->minus);
    fe_mul(&t, &terms->u, &terms->v);
    fe_add(&out->y, &out->y, &t);
}

static void point_sum(point *out, const fe *xx, const fe *yy, const fe *zz,
                       const fe *xy, const fe *xz, const fe *yz) {
    addition_terms terms;
    fe t;

    point_addition_terms(&terms, xx, yy, zz, xz);
    point_sum_xy(out, &terms, xy, yz);
    fe_mul(&t, xy, &terms.u);
    fe_mul(&out->z, yz, &terms.minus);
    fe_add(&out->z, &out->z, &t);
}

/* Recover a0*b1 + a1*b0 from the product of sums. */
static void cross_product(fe *out, const fe *a0, const fe *a1, const fe *b0, const fe *b1,
                          const fe *product0, const fe *product1) {
    fe bsum;

    fe_add(out, a0, a1);
    fe_add(&bsum, b0, b1);
    fe_mul(out, out, &bsum);
    fe_sub(out, out, product0);
    fe_sub(out, out, product1);
}

void point_add(point *out, const point *a, const point *b) {
    fe xx, yy, zz, xy, xz, yz;

    /* Complete addition for a = -3 (Renes-Costello-Batina algorithm 4). */
    fe_mul(&xx, &a->x, &b->x);
    fe_mul(&yy, &a->y, &b->y);
    fe_mul(&zz, &a->z, &b->z);
    cross_product(&xy, &a->x, &a->y, &b->x, &b->y, &xx, &yy);
    cross_product(&xz, &a->x, &a->z, &b->x, &b->z, &xx, &zz);
    cross_product(&yz, &a->y, &a->z, &b->y, &b->z, &yy, &zz);
    point_sum(out, &xx, &yy, &zz, &xy, &xz, &yz);
}

static void point_add_affine(point *out, const point *a, const generator_affine *b) {
    fe xx, yy, xy, xz, yz;
    const fe zz = a->z;

    /* Complete mixed addition, with the second point's z equal to one. */
    fe_mul(&xx, &a->x, &b->x);
    fe_mul(&yy, &a->y, &b->y);
    cross_product(&xy, &a->x, &a->y, &b->x, &b->y, &xx, &yy);
    fe_mul(&xz, &a->z, &b->x);
    fe_add(&xz, &xz, &a->x);
    fe_mul(&yz, &a->z, &b->y);
    fe_add(&yz, &yz, &a->y);
    point_sum(out, &xx, &yy, &zz, &xy, &xz, &yz);
}

void point_double(point *out, const point *p) {
    addition_terms terms;
    fe xx, yy, zz, xy, xz, yz;

    /* Exception-free doubling for a = -3 (algorithm 6). */
    fe_square(&xx, &p->x);
    fe_square(&yy, &p->y);
    fe_square(&zz, &p->z);
    fe_mul(&xy, &p->x, &p->y);
    fe_scale_pow2(&xy, &xy, 1);
    fe_mul(&xz, &p->x, &p->z);
    fe_scale_pow2(&xz, &xz, 1);
    fe_mul(&yz, &p->y, &p->z);
    fe_scale_pow2(&yz, &yz, 1);
    point_addition_terms(&terms, &xx, &yy, &zz, &xz);
    point_sum_xy(out, &terms, &xy, &yz);
    fe_mul(&out->z, &yz, &yy);
    fe_scale_pow2(&out->z, &out->z, 2);
}

void point_negate(point *out, const point *p) {
    *out = *p;
    fe_negate(&out->y, &out->y);
}

uint32_t point_is_infinity(const point *p) {
    return fe_is_zero(&p->z);
}

uint32_t point_to_affine(fe *x, fe *y, const point *p) {
    fe inverse;
    const uint32_t finite = point_is_infinity(p) ^ 1u;

    fe_inverse(&inverse, &p->z);
    fe_mul(x, &p->x, &inverse);
    fe_mul(y, &p->y, &inverse);
    secure_clear(&inverse, sizeof(inverse));
    return finite;
}

static uint32_t point_digit_equal(uint32_t a, uint32_t b) {
    return (uint32_t)(((uint64_t)(a ^ b) - 1u) >> 63);
}

static void point_select(point *out, const point *a, const point *b, uint32_t choose_b) {
    fe_select(&out->x, &a->x, &b->x, choose_b);
    fe_select(&out->y, &a->y, &b->y, choose_b);
    fe_select(&out->z, &a->z, &b->z, choose_b);
}

enum { SECRET_POINT_WIDTH = 5, SECRET_POINT_ENTRIES = 1 << (SECRET_POINT_WIDTH - 1) };

typedef struct {
    fe x, y, z;
} jacobian_point;

static void jacobian_double(jacobian_point *p) {
    fe delta, gamma, beta, alpha, difference;

    /* The a=-3 Jacobian doubling formula dbl-2001-b. */
    fe_square(&delta, &p->z);
    fe_square(&gamma, &p->y);
    fe_mul(&beta, &p->x, &gamma);
    fe_mul3_sum_diff(&alpha, &p->x, &delta);
    fe_square_sum_sub_sum(&p->z, &p->y, &p->z, &gamma, &delta);
    fe_square_sub_scaled(&p->x, &alpha, &beta, 3);
    fe_scaled_sub(&difference, &beta, 2, &p->x);
    fe_mul_sub_square_8(&p->y, &alpha, &difference, &gamma);
}

static void jacobian_from_point(jacobian_point *q, fe *z_squared, const point *p) {
    const uint32_t infinity = point_is_infinity(p);

    /* (X:Y:Z) -> (XZ:YZ^2:Z), with (1:1:0) for infinity. */
    q->z = p->z;
    fe_square(z_squared, &q->z);
    fe_mul(&q->x, &p->x, &q->z);
    fe_mul(&q->y, &p->y, z_squared);
    fe_select(&q->x, &q->x, &point_infinity.y, infinity);
    fe_select(&q->y, &q->y, &point_infinity.y, infinity);
}

static void jacobian_to_point(point *p, const jacobian_point *q) {
    fe z_squared;

    /* (X:Y:Z) -> (XZ:Y:Z^3), with (0:1:0) for infinity. */
    fe_mul(&p->x, &q->x, &q->z);
    p->y = q->y;
    fe_square(&z_squared, &q->z);
    fe_mul(&p->z, &z_squared, &q->z);
    fe_select(&p->y, &p->y, &point_infinity.y, point_is_infinity(p));
    secure_clear(&z_squared, sizeof(z_squared));
}

static void jacobian_select(jacobian_point *out, const jacobian_point *a,
                            const jacobian_point *b, uint32_t use_b) {
    fe_select(&out->x, &a->x, &b->x, use_b);
    fe_select(&out->y, &a->y, &b->y, use_b);
    fe_select(&out->z, &a->z, &b->z, use_b);
}

static void jacobian_double_window(jacobian_point *p) {
    unsigned i;

    for (i = 0; i < SECRET_POINT_WIDTH; ++i) {
        jacobian_double(p);
    }
}

typedef struct {
    jacobian_point p;
    fe z_squared, z_cubed;
} jacobian_cached;

typedef struct {
    jacobian_cached base;
    jacobian_point twice;
} jacobian_term;

static void jacobian_cache(jacobian_cached *cache, const point *p) {
    jacobian_from_point(&cache->p, &cache->z_squared, p);
    fe_mul(&cache->z_cubed, &cache->z_squared, &cache->p.z);
}

static void jacobian_term_double(jacobian_term *term) {
    term->twice = term->base.p;
    jacobian_double(&term->twice);
}

static void jacobian_fill(jacobian_term *term, const point *p) {
    jacobian_cache(&term->base, p);
    jacobian_term_double(term);
}

static void jacobian_sign(jacobian_term *term, uint32_t negate, int check_exceptions) {
    fe negative_y;

    fe_negate(&negative_y, &term->base.p.y);
    fe_select(&term->base.p.y, &term->base.p.y, &negative_y, negate);
    if (check_exceptions) {
        fe_negate(&negative_y, &term->twice.y);
        fe_select(&term->twice.y, &term->twice.y, &negative_y, negate);
    }
    secure_clear(&negative_y, sizeof(negative_y));
}

static void jacobian_select_table(jacobian_term *out, const jacobian_term table[SECRET_POINT_ENTRIES],
                                  uint32_t digit, int check_exceptions) {
    const size_t bytes = check_exceptions ? sizeof(*out) : sizeof(out->base);
    unsigned char *destination = (unsigned char *)out;
    unsigned char mask[SECRET_POINT_ENTRIES];
    unsigned i;

    for (i = 0; i < SECRET_POINT_ENTRIES; ++i) {
        mask[i] = (unsigned char)limbs_mask(point_digit_equal(digit, i));
    }
    /* Reduce each byte across entries before storing it. The column
     * count is public and one mask is reused per entry. */
    for (i = 0; i < bytes; ++i) {
        unsigned char selected = 0;
        unsigned j;

        for (j = 0; j < SECRET_POINT_ENTRIES; ++j) {
            const unsigned char *source = (const unsigned char *)&table[j];

            selected |= source[i] & mask[j];
        }
        destination[i] = selected;
    }
    secure_clear(mask, sizeof(mask));
}

static uint32_t jacobian_add_formula(jacobian_point *sum, const jacobian_point *a,
                                     const jacobian_cached *b, int affine, int test_equal) {
    fe z1z1, u1, s1, h, r, hh, hhh, v;

    /* add-1998-cmo-2 with the table entry's Z^2 and Z^3 cached.
     * The public affine specialization has Z=1. The sum may alias a. */
    fe_square(&z1z1, &a->z);
    if (affine) {
        u1 = a->x;
        s1 = a->y;
    } else {
        fe_mul(&u1, &a->x, &b->z_squared);
        fe_mul(&s1, &a->y, &b->z_cubed);
    }
    fe_mul(&h, &b->p.x, &z1z1);
    fe_sub(&h, &h, &u1);
    fe_mul(&r, &z1z1, &a->z);
    fe_mul(&r, &r, &b->p.y);
    fe_sub(&r, &r, &s1);

    fe_square(&hh, &h);
    fe_mul(&hhh, &h, &hh);
    fe_mul(&v, &u1, &hh);
    fe_square_sub_scaled(&sum->x, &r, &v, 1);
    fe_sub(&sum->x, &sum->x, &hhh);
    fe_sub(&sum->y, &v, &sum->x);
    fe_mul(&sum->y, &r, &sum->y);
    fe_mul(&s1, &s1, &hhh);
    fe_sub(&sum->y, &sum->y, &s1);
    fe_mul(&sum->z, &a->z, &h);
    if (!affine) {
        fe_mul(&sum->z, &sum->z, &b->p.z);
    }
    return test_equal ? fe_is_zero(&h) & fe_is_zero(&r) : 0;
}

static void jacobian_add_term(jacobian_point *out, const jacobian_point *a, const jacobian_term *b) {
    const uint32_t a_infinity = fe_is_zero(&a->z);
    const uint32_t b_infinity = fe_is_zero(&b->base.p.z);
    jacobian_point sum;
    const uint32_t equal = jacobian_add_formula(&sum, a, &b->base, 0, 1);

    /* Equal finite inputs use the cached double. Infinity masks take
     * precedence, and the formula yields Z=0 for inverse inputs. */
    jacobian_select(&sum, &sum, &b->twice, equal);
    jacobian_select(&sum, &sum, a, b_infinity);
    jacobian_select(out, &sum, &b->base.p, a_infinity);
}

static void jacobian_cache_coordinates(jacobian_cached *cache) {
    fe_square(&cache->z_squared, &cache->p.z);
    fe_mul(&cache->z_cubed, &cache->z_squared, &cache->p.z);
}

static void jacobian_odd_multiples(jacobian_term table[SECRET_POINT_ENTRIES], const point *p) {
    jacobian_term step;
    unsigned i;

    /* Keep the odd multiples in the same coordinates the window loop uses.
     * Each new entry adds 2P, whose cached powers and double are shared. */
    jacobian_fill(&table[0], p);
    step.base.p = table[0].twice;
    jacobian_cache_coordinates(&step.base);
    jacobian_term_double(&step);
    for (i = 1; i < SECRET_POINT_ENTRIES; ++i) {
        jacobian_term *term = &table[i];

        jacobian_add_term(&term->base.p, &table[i - 1].base.p, &step);
        jacobian_cache_coordinates(&term->base);
        jacobian_term_double(term);
    }
    secure_clear(&step, sizeof(step));
}

static uint32_t secret_point_window(const uint8_t *encoded, unsigned length, unsigned bit) {
    const unsigned byte = length - 1 - bit / 8;
    const unsigned shift = bit % 8;
    uint32_t word = encoded[byte];

    if (shift + SECRET_POINT_WIDTH > 8) {
        word |= (uint32_t)encoded[byte - 1] << 8;
    }
    return (word >> shift) & ((1u << SECRET_POINT_WIDTH) - 1u);
}

static void point_mul_encoded(point *out, const point *p, const uint8_t *encoded, unsigned length) {
    /* Both scalar encodings use one bit of the first byte. */
    const unsigned bits = 8u * length - 7u;
    const unsigned windows = (bits + SECRET_POINT_WIDTH - 1) / SECRET_POINT_WIDTH;
    jacobian_term table[SECRET_POINT_ENTRIES], selected;
    jacobian_point acc = {{{1}}, {{1}}, {{0}}};
    point correction, homogeneous;
    unsigned row;

    jacobian_odd_multiples(table, p);
    /* For B bits rounded to whole windows, split floor(k/2)+2^(B-1)
     * into digits d. The signed digits 2d-31 reconstruct k if it is
     * odd and k+1 otherwise. Insert the high bit and subtract P for
     * even k in fixed time. No reduction modulo the order is needed. */
    for (row = windows; row != 0; --row) {
        const uint32_t first = (uint32_t)(row == windows);
        const uint32_t digit = secret_point_window(encoded, length, (row - 1) * SECRET_POINT_WIDTH + 1)
            | (first << (SECRET_POINT_WIDTH - 1));
        const uint32_t negate = (digit >> (SECRET_POINT_WIDTH - 1)) ^ 1u;
        const uint32_t index = (digit ^ (0u - negate)) & (SECRET_POINT_ENTRIES - 1u);

        /* With r windows below this row, the integer represented by the
         * signed digits has the form 32^r*(A+d)+L with |L| < 32^r.
         * A is a positive multiple of 32 after the first row, and d is
         * odd with |d| <= 31. While bits-5r <= 520, A < 2^520+32 < n-31.
         * Thus A and d are nonzero and A != ±d modulo the P-521 order.
         * For an infinity base, the formula still returns Z=0. */
#ifdef SECP521R1_TEST_EXHAUSTIVE
        const int check_exceptions = 1;
#else
        const int check_exceptions = bits > 520 + (row - 1) * SECRET_POINT_WIDTH;
#endif

        jacobian_select_table(&selected, table, index, check_exceptions);
        jacobian_sign(&selected, negate, check_exceptions);
        if (row == windows) {
            acc = selected.base.p;
        } else {
            jacobian_double_window(&acc);
            if (check_exceptions) {
                jacobian_add_term(&acc, &acc, &selected);
            } else {
                jacobian_add_formula(&acc, &acc, &selected.base, 0, 0);
            }
        }
    }
    point_negate(&correction, p);
    point_select(&correction, &correction, &point_infinity, encoded[length - 1] & 1u);
    jacobian_to_point(&homogeneous, &acc);
    point_add(out, &homogeneous, &correction);
    secure_clear(&acc, sizeof(acc));
    secure_clear(&selected, sizeof(selected));
    secure_clear(&correction, sizeof(correction));
    secure_clear(&homogeneous, sizeof(homogeneous));
    secure_clear(table, sizeof(table));
}

void point_mul(point *out, const point *p, const scalar *k) {
    uint8_t encoded[SCALAR_BYTES];

    scalar_encode(encoded, k);
    point_mul_encoded(out, p, encoded, sizeof(encoded));
    secure_clear(encoded, sizeof(encoded));
}

void point_rescale(point *out, const point *p, const fe *scale) {
    fe_mul(&out->x, &p->x, scale);
    fe_mul(&out->y, &p->y, scale);
    fe_mul(&out->z, &p->z, scale);
}

void point_mul_blinded(point *out, const point *p, const scalar *k,
                       const fe *scale, const uint8_t blind[SCALAR_BLIND_BYTES]) {
    uint8_t encoded[SCALAR_BLINDED_BYTES];
    point scaled;

    point_rescale(&scaled, p, scale);
    scalar_encode_blinded(encoded, k, blind);
    point_mul_encoded(out, &scaled, encoded, sizeof(encoded));
    secure_clear(encoded, sizeof(encoded));
    secure_clear(&scaled, sizeof(scaled));
}

static void point_select_generator(generator_affine *out, unsigned block, uint32_t digit) {
    const generator_affine *table = generator_table[block];
    const uint32_t negate = digit >> (GENERATOR_TEETH - 1);
    const uint32_t index = (digit ^ (0u - negate)) & (GENERATOR_ENTRIES - 1u);
    fe negative_y;
    unsigned i;

    *out = table[0];
    for (i = 1; i < GENERATOR_ENTRIES; ++i) {
        const uint32_t same = point_digit_equal(index, i);
        fe_select(&out->x, &out->x, &table[i].x, same);
        fe_select(&out->y, &out->y, &table[i].y, same);
    }
    fe_negate(&negative_y, &out->y);
    fe_select(&out->y, &out->y, &negative_y, negate);
    secure_clear(&negative_y, sizeof(negative_y));
}

void point_mul_generator_scaled(point *out, const scalar *k, const fe *scale) {
    uint8_t encoded[SCALAR_BYTES];
    scalar recoded;
    generator_affine term;
    point acc = point_infinity;
    unsigned row, block, tooth;

    acc.y = *scale;
    /* Let bits be the width of the comb. With d congruent to
     * k + (2^bits-1)/2 modulo the generator's order, the selected
     * signed powers of G/2 sum to k*G. Each iteration supplies a row shift. */
    scalar_decode_reduce(&recoded, generator_comb_offset);
    scalar_add(&recoded, &recoded, k);
    scalar_encode(encoded, &recoded);
    for (row = GENERATOR_SPACING; row > 0; --row) {
        for (block = 0; block < GENERATOR_BLOCKS; ++block) {
            uint32_t digit = 0;

            for (tooth = 0; tooth < GENERATOR_TEETH; ++tooth) {
                const unsigned bit = (block * GENERATOR_TEETH + tooth) * GENERATOR_SPACING + row - 1;
                const uint32_t byte = encoded[SCALAR_BYTES - 1 - bit / 8];
                digit |= ((byte >> (bit % 8)) & 1u) << tooth;
            }
            point_select_generator(&term, block, digit);
            point_add_affine(&acc, &acc, &term);
        }
        if (row != 1) {
            point_double(&acc, &acc);
        }
    }
    *out = acc;
    secure_clear(&acc, sizeof(acc));
    secure_clear(&term, sizeof(term));
    secure_clear(encoded, sizeof(encoded));
    secure_clear(&recoded, sizeof(recoded));
}

void point_mul_generator(point *out, const scalar *k) {
    point_mul_generator_scaled(out, k, &point_infinity.y);
}

/* The extra digit accommodates a carry out of the 521-bit representative. */
enum { WNAF_DIGITS = 522, POINT_WNAF_WIDTH = 5 };

static unsigned scalar_wnaf_var(int8_t digits[WNAF_DIGITS], const scalar *value, unsigned width) {
    uint8_t encoded[SCALAR_BYTES], little_endian[SCALAR_BYTES + 1] = {0};
    const unsigned radix = 1u << width;
    unsigned bit = 0, carry = 0, used = 0;
    unsigned i;

    scalar_encode(encoded, value);
    for (i = 0; i < SCALAR_BYTES; ++i) {
        little_endian[i] = encoded[SCALAR_BYTES - 1 - i];
    }
    while (bit < WNAF_DIGITS) {
        const unsigned byte = bit / 8;
        const unsigned pair = little_endian[byte] | ((unsigned)little_endian[byte + 1] << 8);
        const unsigned word = ((pair >> (bit % 8)) & (radix - 1)) + carry;

        /* An even low bit emits zero. An odd window contributes a
         * centered digit and leaves the following width-1 bits zero. */
        if ((word & 1u) == 0) {
            ++bit;
            continue;
        }
        carry = word >> (width - 1);
        digits[bit] = (int8_t)((int)word - (int)(carry * radix));
        used = bit + 1;
        bit += width;
    }
    return used;
}

static unsigned odd_multiple_index(int digit) {
    return (unsigned)(digit < 0 ? -digit : digit) >> 1;
}

static void jacobian_add_var(jacobian_point *acc, const jacobian_cached *term, int affine) {
    jacobian_point sum;

    if (!affine && fe_is_zero(&term->p.z)) {
        return;
    }
    if (fe_is_zero(&acc->z)) {
        *acc = term->p;
        return;
    }
    if (jacobian_add_formula(&sum, acc, term, affine, 1)) {
        jacobian_double(acc);
    } else {
        *acc = sum;
    }
}

void point_mul_double_var(point *out, const scalar *g, const point *p, const scalar *k) {
    int8_t generator_digits[WNAF_DIGITS] = {0}, point_digits[WNAF_DIGITS] = {0};
    const unsigned g_bits = scalar_wnaf_var(generator_digits, g, GENERATOR_WNAF_WIDTH);
    const unsigned p_bits = scalar_wnaf_var(point_digits, k, POINT_WNAF_WIDTH);
    jacobian_cached odd[1u << (POINT_WNAF_WIDTH - 2)];
    jacobian_point acc = {{{1}}, {{1}}, {{0}}};
    unsigned bit = g_bits > p_bits ? g_bits : p_bits;

    if (p_bits != 0) {
        point term = *p, twice;
        unsigned i;

        jacobian_cache(&odd[0], &term);
        point_double(&twice, p);
        for (i = 1; i < sizeof(odd) / sizeof(odd[0]); ++i) {
            point_add(&term, &term, &twice);
            jacobian_cache(&odd[i], &term);
        }
    }
    while (bit != 0) {
        const int g_digit = generator_digits[--bit];
        const int p_digit = point_digits[bit];

        jacobian_double(&acc);
        if (g_digit != 0) {
            const generator_affine *fixed = &generator_odd[odd_multiple_index(g_digit)];
            jacobian_cached term = {{fixed->x, fixed->y, point_infinity.y}, {{1}}, {{1}}};

            if (g_digit < 0) {
                fe_negate(&term.p.y, &term.p.y);
            }
            jacobian_add_var(&acc, &term, 1);
        }
        if (p_digit != 0) {
            jacobian_cached term = odd[odd_multiple_index(p_digit)];

            if (p_digit < 0) {
                fe_negate(&term.p.y, &term.p.y);
            }
            jacobian_add_var(&acc, &term, 0);
        }
    }
    jacobian_to_point(out, &acc);
}

static void point_rhs(fe *out, const fe *x) {
    fe triple;

    fe_triple(&triple, x);
    fe_square(out, x);
    fe_mul(out, out, x);
    fe_sub(out, out, &triple);
    fe_add(out, out, &curve_b);
}

int point_parse(point *out, const uint8_t *bytes, size_t length) {
    fe rhs, y2, negative;
    point p = { {{0}}, {{0}}, {{1}} };

    *out = point_infinity;
    if (length == POINT_COMPRESSED_BYTES && (bytes[0] == 2 || bytes[0] == 3)) {
        if (!fe_decode(&p.x, bytes + 1)) {
            return 0;
        }
        point_rhs(&rhs, &p.x);
        if (!fe_sqrt(&p.y, &rhs)) {
            return 0;
        }
        fe_negate(&negative, &p.y);
        fe_select(&p.y, &p.y, &negative, (fe_is_odd(&p.y) ^ bytes[0]) & 1u);
    } else if (length == POINT_UNCOMPRESSED_BYTES && bytes[0] == 4) {
        if (!fe_decode(&p.x, bytes + 1) || !fe_decode(&p.y, bytes + 1 + FE_BYTES)) {
            return 0;
        }
        point_rhs(&rhs, &p.x);
        fe_square(&y2, &p.y);
        if (!fe_equal(&rhs, &y2)) {
            return 0;
        }
    } else {
        return 0;
    }
    *out = p;
    return 1;
}

int point_serialize(uint8_t *bytes, size_t length, const point *p) {
    fe x, y;

    if (length != POINT_COMPRESSED_BYTES && length != POINT_UNCOMPRESSED_BYTES) {
        return 0;
    }
    if (!point_to_affine(&x, &y, p)) {
        return 0;
    }
    point_encode_affine(bytes, length, &x, &y);
    return 1;
}

void point_encode_affine(uint8_t *bytes, size_t length, const fe *x, const fe *y) {
    fe_encode(bytes + 1, x);
    if (length == POINT_COMPRESSED_BYTES) {
        bytes[0] = (uint8_t)(2u | fe_is_odd(y));
    } else {
        bytes[0] = 4;
        fe_encode(bytes + 1 + FE_BYTES, y);
    }
}
