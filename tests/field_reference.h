#ifndef SECP521R1_FIELD_REFERENCE_H
#define SECP521R1_FIELD_REFERENCE_H

#include "../src/field.h"

typedef enum { FIELD_REF_ADD, FIELD_REF_MUL, FIELD_REF_SQUARE } field_ref_op;

void field_reference(uint8_t out[FE_BYTES], const uint8_t left[FE_BYTES],
                     const uint8_t right[FE_BYTES], field_ref_op op);

#endif
