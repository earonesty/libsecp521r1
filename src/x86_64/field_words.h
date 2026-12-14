#ifndef SECP521R1_X86_64_FIELD_WORDS_H
#define SECP521R1_X86_64_FIELD_WORDS_H

#include "../clear.h"
#include "../field.h"

/* The assembly routines use fully reduced, little-endian 64-bit words. */
enum { NATIVE_FE_WORDS = 9 };

static inline void native_pack(uint64_t out[NATIVE_FE_WORDS], const fe *in) {
    uint32_t words[FE_LIMBS];
    unsigned i;

    fe_export_words(words, in);
    for (i = 0; i < NATIVE_FE_WORDS - 1; ++i) {
        out[i] = words[2 * i] | ((uint64_t)words[2 * i + 1] << 32);
    }
    out[NATIVE_FE_WORDS - 1] = words[FE_LIMBS - 1];
    secure_clear(words, sizeof(words));
}

static inline void native_unpack(fe *out, const uint64_t in[NATIVE_FE_WORDS]) {
    uint32_t words[FE_LIMBS];
    unsigned i;

    for (i = 0; i < NATIVE_FE_WORDS - 1; ++i) {
        words[2 * i] = (uint32_t)in[i];
        words[2 * i + 1] = (uint32_t)(in[i] >> 32);
    }
    words[FE_LIMBS - 1] = (uint32_t)in[NATIVE_FE_WORDS - 1];
    fe_import_words(out, words);
    secure_clear(words, sizeof(words));
}

#endif
