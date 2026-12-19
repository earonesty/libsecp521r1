/* A separate test translation unit for the native point path when
 * Valgrind masks ADX. The test launcher checks real CPU support before
 * entering Valgrind. Production group.c is compiled as usual. */
#include <cpuid.h>

static unsigned dispatch_checks;

static int test_native_cpuid_count(unsigned leaf, unsigned subleaf,
                                   unsigned *eax, unsigned *ebx,
                                   unsigned *ecx, unsigned *edx) {
    int valid = __get_cpuid_count(leaf, subleaf, eax, ebx, ecx, edx);

    if (valid && leaf == 7 && subleaf == 0) {
        ++dispatch_checks;
        *ebx |= bit_BMI2 | bit_ADX;
    }
    return valid;
}

int test_native_dispatch_exercised(void) {
    return dispatch_checks != 0;
}

#define __get_cpuid_count test_native_cpuid_count
#include "../src/group.c"
