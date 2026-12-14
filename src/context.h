#ifndef SECP521R1_CONTEXT_H
#define SECP521R1_CONTEXT_H

#include "group.h"
#include "secp521r1.h"

struct secp521r1_context {
    scalar blind;
    point correction;
    fe scale;
    uint8_t variable_blind[SCALAR_BLIND_BYTES];
    int randomized;
};

void context_mul_generator(point *out, const secp521r1_context *context, const scalar *key);
void context_mul_peer(point *out, const secp521r1_context *context, const point *peer, const scalar *key);

#endif
