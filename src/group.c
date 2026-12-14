#include "group.h"
#include "clear.h"

/* Curve coefficient b and generator from NIST SP 800-186, section 3.2.1.5. */
static const fe curve_b = {{
    0x6b503f00u, 0xef451fd4u, 0x3d2c34f1u, 0x3573df88u, 0x3bb1bf07u,
    0x1652c0bdu, 0xec7e937bu, 0x56193951u, 0x8ef109e1u, 0xb8b48991u,
    0x99b315f3u, 0xa2da725bu, 0xb68540eeu, 0x929a21a0u, 0x8e1c9a1fu,
    0x953eb961u, 0x00000051u
}};

const point point_generator = {
    {{
        0xc2e5bd66u, 0xf97e7e31u, 0x856a429bu, 0x3348b3c1u, 0xa2ffa8deu,
        0xfe1dc127u, 0xefe75928u, 0xa14b5e77u, 0x6b4d3dbau, 0xf828af60u,
        0x053fb521u, 0x9c648139u, 0x2395b442u, 0x9e3ecb66u, 0x0404e9cdu,
        0x858e06b7u, 0x000000c6u
    }},
    {{
        0x9fd16650u, 0x88be9476u, 0xa272c240u, 0x353c7086u, 0x3fad0761u,
        0xc550b901u, 0x5ef42640u, 0x97ee7299u, 0x273e662cu, 0x17afbd17u,
        0x579b4468u, 0x98f54449u, 0x2c7d1bd9u, 0x5c8a5fb4u, 0x9a3bc004u,
        0x39296a78u, 0x00000118u
    }},
    {{1}}
};
const point point_infinity = { {{0}}, {{1}}, {{0}} };

/* The shared middle terms in Renes-Costello-Batina algorithms 4 and 6. */
typedef struct {
    fe plus, minus, u, v;
} addition_terms;

typedef struct {
    fe x, y;
} generator_affine;

#include "precomputed_generator.inc"

static void fe_triple(fe *out, const fe *a) {
    fe twice;

    fe_add(&twice, a, a);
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
    fe_add(&xy, &xy, &xy);
    fe_mul(&xz, &p->x, &p->z);
    fe_add(&xz, &xz, &xz);
    fe_mul(&yz, &p->y, &p->z);
    fe_add(&yz, &yz, &yz);
    point_addition_terms(&terms, &xx, &yy, &zz, &xz);
    point_sum_xy(out, &terms, &xy, &yz);
    fe_mul(&out->z, &yz, &yy);
    fe_add(&out->z, &out->z, &out->z);
    fe_add(&out->z, &out->z, &out->z);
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

static void point_select_table(point *out, const point table[16], uint32_t digit) {
    unsigned i;

    *out = table[0];
    for (i = 1; i < 16; ++i) {
        const uint32_t same = point_digit_equal(digit, i);
        fe_select(&out->x, &out->x, &table[i].x, same);
        fe_select(&out->y, &out->y, &table[i].y, same);
        fe_select(&out->z, &out->z, &table[i].z, same);
    }
}

static void point_mul_window(point *out, point *selected, const point table[16], uint32_t digit) {
    unsigned i;

    for (i = 0; i < 4; ++i) {
        point_double(out, out);
    }
    point_select_table(selected, table, digit);
    point_add(out, out, selected);
}

static void point_mul_encoded(point *out, const point *p, const uint8_t *encoded, unsigned length) {
    point table[16], acc, selected;
    unsigned i;

    table[0] = point_infinity;
    table[1] = *p;
    for (i = 2; i < 16; ++i) {
        point_add(&table[i], &table[i - 1], p);
    }
    /* The first byte of either encoding contains at most one scalar
     * bit. Process the remaining bytes in full four-bit windows. */
    point_select_table(&acc, table, encoded[0]);
    for (i = 1; i < length; ++i) {
        point_mul_window(&acc, &selected, table, encoded[i] >> 4);
        point_mul_window(&acc, &selected, table, encoded[i] & 15u);
    }
    *out = acc;
    secure_clear(&acc, sizeof(acc));
    secure_clear(&selected, sizeof(selected));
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
    /* With d = k + (2^528-1)/2 mod n, the signed powers of G/2
     * selected by d sum to k*G. Each table row groups six powers
     * spaced 22 bits apart. The iteration step supplies the row shift. */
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

void point_mul_double_var(point *out, const scalar *g, const point *p, const scalar *k) {
    uint8_t generator_scalar[SCALAR_BYTES], point_scalar[SCALAR_BYTES];
    point table[16], acc;
    unsigned i;

    /* Table index 4*i+j holds i*G + j*p. Both multipliers are public. */
    table[0] = point_infinity;
    table[1] = *p;
    point_double(&table[2], p);
    point_add(&table[3], &table[2], p);
    for (i = 4; i < 16; ++i) {
        point_add(&table[i], &table[i - 4], &point_generator);
    }
    scalar_encode(generator_scalar, g);
    scalar_encode(point_scalar, k);
    acc = table[(generator_scalar[0] << 2) | point_scalar[0]];
    for (i = 1; i < SCALAR_BYTES; ++i) {
        int shift;

        for (shift = 6; shift >= 0; shift -= 2) {
            const unsigned u = ((unsigned)generator_scalar[i] >> shift) & 3u;
            const unsigned v = ((unsigned)point_scalar[i] >> shift) & 3u;
            const unsigned digit = (u << 2) | v;

            point_double(&acc, &acc);
            point_double(&acc, &acc);
            if (digit != 0) {
                point_add(&acc, &acc, &table[digit]);
            }
        }
    }
    *out = acc;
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
        fe_select(&p.y, &p.y, &negative, (p.y.limb[0] ^ bytes[0]) & 1u);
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
        bytes[0] = (uint8_t)(2u | (y->limb[0] & 1u));
    } else {
        bytes[0] = 4;
        fe_encode(bytes + 1 + FE_BYTES, y);
    }
}
