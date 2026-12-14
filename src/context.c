#include "context.h"
#include "clear.h"
#include "sha512.h"

#include <string.h>

typedef struct {
    char prefix;
    secp521r1_context context;
} context_alignment;

size_t secp521r1_context_preallocated_size(void) {
    return sizeof(secp521r1_context);
}

size_t secp521r1_context_preallocated_alignment(void) {
    return offsetof(context_alignment, context);
}

static int context_storage_valid(const void *memory, size_t length) {
    return memory != NULL && length >= sizeof(secp521r1_context) &&
        (uintptr_t)memory % secp521r1_context_preallocated_alignment() == 0;
}

secp521r1_context *secp521r1_context_preallocated_create(void *memory, size_t length) {
    if (!context_storage_valid(memory, length)) {
        return NULL;
    }
    memset(memory, 0, sizeof(secp521r1_context));
    return memory;
}

secp521r1_context *secp521r1_context_preallocated_clone(const secp521r1_context *source,
                                                        void *memory, size_t length) {
    const uintptr_t from = (uintptr_t)source, to = (uintptr_t)memory;

    if (source == NULL || !context_storage_valid(memory, length)) {
        return NULL;
    }
    /* Subtract in address order so the overlap check cannot wrap. */
    if ((from <= to ? to - from : from - to) < sizeof(*source)) {
        return NULL;
    }
    return memcpy(memory, source, sizeof(*source));
}

void secp521r1_context_preallocated_destroy(secp521r1_context *context) {
    if (context != NULL) {
        secure_clear(context, sizeof(*context));
    }
}

static void derive_blind(uint8_t *out, size_t length, const uint8_t *seed, uint8_t domain) {
    static const uint8_t label[] = "libsecp521r1 context blinding v1";
    hmac_sha512 mac;
    uint8_t block[SHA512_BYTES], selector[2] = {domain, 0};

    /* A fixed, public domain and block index separate the derived
     * values and expand the seed to the full field and scalar widths. */
    while (length != 0) {
        const size_t count = length < sizeof(block) ? length : sizeof(block);

        hmac_sha512_init(&mac, seed, SECP521R1_CONTEXT_SEED_BYTES);
        hmac_sha512_update(&mac, label, sizeof(label) - 1);
        hmac_sha512_update(&mac, selector, sizeof(selector));
        hmac_sha512_final(&mac, block);
        memcpy(out, block, count);
        out += count;
        length -= count;
        ++selector[1];
    }
    secure_clear(block, sizeof(block));
}

int secp521r1_context_randomize(secp521r1_context *context, const uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES]) {
    static const fe one = {{1}};
    static const uint8_t one_encoded[SCALAR_BYTES] = {[SCALAR_BYTES - 1] = 1};
    uint8_t encoded[SCALAR_BYTES];
    fe scale;
    scalar blind, fallback;
    point correction;

    if (context == NULL) {
        return 0;
    }
    if (seed == NULL) {
        secure_clear(context, sizeof(*context));
        return 1;
    }

    /* Truncate to 521 bits, reduce, and map zero to one in fixed time. */
    derive_blind(encoded, sizeof(encoded), seed, 0);
    encoded[0] &= 1u;
    scalar_decode_reduce(&blind, encoded);
    scalar_decode_reduce(&fallback, one_encoded);
    scalar_select(&blind, &blind, &fallback, scalar_is_zero(&blind));
    derive_blind(encoded, sizeof(encoded), seed, 1);
    encoded[0] &= 1u;
    fe_decode_reduce(&scale, encoded);
    fe_select(&scale, &scale, &one, fe_is_zero(&scale));
    point_mul_generator_scaled(&correction, &blind, &scale);
    point_negate(&correction, &correction);

    derive_blind(encoded, sizeof(context->variable_blind), seed, 2);
    /* Give every multiplier the same 128-bit length. */
    encoded[0] |= 0x80u;
    memcpy(context->variable_blind, encoded, sizeof(context->variable_blind));
    context->blind = blind;
    context->scale = scale;
    context->correction = correction;
    context->randomized = 1;

    secure_clear(encoded, sizeof(encoded));
    secure_clear(&blind, sizeof(blind));
    secure_clear(&scale, sizeof(scale));
    secure_clear(&correction, sizeof(correction));
    return 1;
}

void context_mul_generator(point *out, const secp521r1_context *context, const scalar *key) {
    scalar masked;

    if (context == NULL || !context->randomized) {
        point_mul_generator(out, key);
        return;
    }
    scalar_add(&masked, key, &context->blind);
    point_mul_generator_scaled(out, &masked, &context->scale);
    point_add(out, out, &context->correction);
    secure_clear(&masked, sizeof(masked));
}

void context_mul_peer(point *out, const secp521r1_context *context, const point *peer, const scalar *key) {
    if (context == NULL || !context->randomized) {
        point_mul(out, peer, key);
        return;
    }
    point_mul_blinded(out, peer, key, &context->scale, context->variable_blind);
}
