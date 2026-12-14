#ifndef SECP521R1_INVERSE_H
#define SECP521R1_INVERSE_H

#include "limbs.h"

/* Invert an ordinary representative below the 521-bit odd prime. Zero
 * maps to zero. The modulus and its inverse modulo 2^62 are public.
 * The portable implementation uses the low 30 bits of that inverse. */
void inverse_fixed(uint32_t out[LIMB_COUNT], const uint32_t in[LIMB_COUNT],
                   const uint32_t modulus[LIMB_COUNT], uint64_t modulus_inverse);

#endif
