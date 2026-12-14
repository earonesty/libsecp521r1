#include "field_reference.h"

void field_reference(uint8_t out[FE_BYTES], const uint8_t left[FE_BYTES],
                     const uint8_t right[FE_BYTES], field_ref_op op) {
    fe a, b, result;

    limbs_decode(a.limb, left);
    limbs_decode(b.limb, right);
    switch (op) {
        case FIELD_REF_ADD: fe_add(&result, &a, &b); break;
        case FIELD_REF_MUL: fe_mul(&result, &a, &b); break;
        case FIELD_REF_SQUARE: fe_square(&result, &a); break;
    }
    limbs_encode(out, result.limb);
}
