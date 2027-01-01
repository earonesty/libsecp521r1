/* Check the recoding length premise at the two public scalar encoders.
 * A full limb buffer may even be a noncanonical Montgomery input. */
#include <assert.h>
#include "../src/scalar.c"

extern uint32_t nondet_limb(void);
extern uint8_t nondet_byte(void);

void check_encoding_bounds(void) {
    scalar k;
    uint8_t blind[SCALAR_BLIND_BYTES];
    uint8_t plain[SCALAR_BYTES], blinded[SCALAR_BLINDED_BYTES];
    for (unsigned i = 0; i < LIMB_COUNT; ++i) {
        k.limb[i] = nondet_limb();
    }
    for (unsigned i = 0; i < SCALAR_BLIND_BYTES; ++i) {
        blind[i] = nondet_byte();
    }
    scalar_encode(plain, &k);
    assert(plain[0] <= 1);
    scalar_encode_blinded(blinded, &k, blind);
    assert(blinded[0] <= 1);
}
