#include "field.h"

#include <stdio.h>
#include <stdlib.h>
#include <valgrind/memcheck.h>

static int check_field(fe a, fe b) {
    fe result;
    uint32_t mask, select;

    VALGRIND_MAKE_MEM_UNDEFINED(&a, sizeof(a));
    VALGRIND_MAKE_MEM_UNDEFINED(&b, sizeof(b));
    if (VALGRIND_GET_VBITS(&a.limb[0], &mask, sizeof(mask)) != 1 || mask != UINT32_MAX) {
        /* Fail if Memcheck is absent or the operand was not marked secret. */
        fputs("Memcheck did not mark the field input secret\n", stderr);
        return 0;
    }

    fe_add(&result, &a, &b);
    fe_sub(&result, &result, &a);
    fe_mul(&result, &result, &b);
    fe_square(&result, &result);
    fe_negate(&result, &result);
    fe_inverse(&result, &result);
    select = fe_sqrt(&result, &result);
    select ^= fe_is_zero(&a);
    select ^= fe_equal(&a, &b);
    fe_select(&result, &result, &a, select);
    return 1;
}

int main(void) {
    const fe values[] = {
        {{0}},
        {{1}},
        {{UINT32_MAX - 1u, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
          UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
          UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
          UINT32_MAX, 511}}
    };
    unsigned i, j;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        for (j = 0; j < sizeof(values) / sizeof(values[0]); ++j) {
            if (!check_field(values[i], values[j])) {
                return EXIT_FAILURE;
            }
        }
    }
    return EXIT_SUCCESS;
}
