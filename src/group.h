#ifndef SECP521R1_GROUP_H
#define SECP521R1_GROUP_H

#include "field.h"
#include "scalar.h"

#include <stddef.h>

enum { POINT_COMPRESSED_BYTES = 1 + FE_BYTES, POINT_UNCOMPRESSED_BYTES = 1 + 2 * FE_BYTES };

/* Homogeneous coordinates with affine coordinates (x/z, y/z).
 * Infinity has x = z = 0 and y nonzero. */
typedef struct {
    fe x, y, z;
} point;

extern const point point_generator;
extern const point point_infinity;

void point_add(point *out, const point *a, const point *b);
void point_double(point *out, const point *p);
void point_negate(point *out, const point *p);
void point_mul(point *out, const point *p, const scalar *k);
/* Fixed-base multiplication out = k*G, with uniform table access. */
void point_mul_generator(point *out, const scalar *k);
/* Public-data joint multiplication out = g*G + k*p. */
void point_mul_double_var(point *out, const scalar *g, const point *p, const scalar *k);
uint32_t point_is_infinity(const point *p);

/* Produce affine coordinates, or clear both outputs for infinity.
 * Returns 1 for a finite point and 0 for infinity. */
uint32_t point_to_affine(fe *x, fe *y, const point *p);

/* SEC 1 finite compressed and uncompressed points. On parse failure
 * set the result to infinity. These operations handle public points. */
int point_parse(point *out, const uint8_t *bytes, size_t length);
int point_serialize(uint8_t *bytes, size_t length, const point *p);
/* The affine coordinates must already be validated, and length must
 * equal POINT_COMPRESSED_BYTES or POINT_UNCOMPRESSED_BYTES. */
void point_encode_affine(uint8_t *bytes, size_t length, const fe *x, const fe *y);

#endif
