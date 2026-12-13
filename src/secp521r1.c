#include "secp521r1.h"
#include "clear.h"
#include "group.h"

#include <string.h>

static uint32_t secret_key_decode(scalar *out, const uint8_t *seckey) {
    const uint32_t in_range = scalar_decode(out, seckey);

    return in_range & (scalar_is_zero(out) ^ 1u);
}

static void mask_bytes(uint8_t *bytes, size_t length, uint32_t valid) {
    const uint8_t mask = (uint8_t)limbs_mask(valid);
    size_t i;

    for (i = 0; i < length; ++i) {
        bytes[i] &= mask;
    }
}

/* The opaque representation is stored in affine form. Revalidate it
 * when crossing back into the group layer. */
static int pubkey_load(point *p, const secp521r1_pubkey *key) {
    uint8_t encoded[POINT_UNCOMPRESSED_BYTES];

    if (key == NULL) {
        return 0;
    }
    encoded[0] = 4;
    memcpy(encoded + 1, key->data, sizeof(key->data));
    return point_parse(p, encoded, sizeof(encoded));
}

static void pubkey_store_affine(secp521r1_pubkey *out, const fe *x, const fe *y) {
    fe_encode(out->data, x);
    fe_encode(out->data + FE_BYTES, y);
}

static uint32_t pubkey_store_point(secp521r1_pubkey *out, const point *p) {
    fe x, y;
    const uint32_t finite = point_to_affine(&x, &y, p);

    pubkey_store_affine(out, &x, &y);
    return finite;
}

int secp521r1_ec_seckey_verify(const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    scalar key;
    uint32_t valid;

    if (seckey == NULL) {
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    secure_clear(&key, sizeof(key));
    return (int)valid;
}

int secp521r1_ec_seckey_negate(uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    scalar key;
    uint32_t valid;

    if (seckey == NULL) {
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    scalar_negate(&key, &key);
    scalar_encode(seckey, &key);
    secure_clear(&key, sizeof(key));
    return (int)valid;
}

static int seckey_tweak(uint8_t *seckey, const uint8_t *tweak,
                        void (*operation)(scalar *, const scalar *, const scalar *)) {
    scalar key, adjustment;
    uint32_t valid;

    if (seckey == NULL) {
        return 0;
    }
    if (tweak == NULL) {
        secure_clear(seckey, SECP521R1_SECKEY_BYTES);
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    valid &= scalar_decode(&adjustment, tweak);
    operation(&key, &key, &adjustment);
    valid &= scalar_is_zero(&key) ^ 1u;
    scalar_encode(seckey, &key);
    mask_bytes(seckey, SECP521R1_SECKEY_BYTES, valid);
    secure_clear(&key, sizeof(key));
    secure_clear(&adjustment, sizeof(adjustment));
    return (int)valid;
}

int secp521r1_ec_seckey_tweak_add(uint8_t seckey[SECP521R1_SECKEY_BYTES],
                                const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    return seckey_tweak(seckey, tweak, scalar_add);
}

int secp521r1_ec_seckey_tweak_mul(uint8_t seckey[SECP521R1_SECKEY_BYTES],
                                const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    return seckey_tweak(seckey, tweak, scalar_mul);
}

int secp521r1_ec_pubkey_create(secp521r1_pubkey *out, const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    scalar key;
    point result;
    uint32_t valid;

    if (out == NULL) {
        return 0;
    }
    if (seckey == NULL) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    point_mul(&result, &point_generator, &key);
    valid &= pubkey_store_point(out, &result);
    mask_bytes(out->data, sizeof(out->data), valid);
    secure_clear(&key, sizeof(key));
    secure_clear(&result, sizeof(result));
    return (int)valid;
}

int secp521r1_ec_pubkey_parse(secp521r1_pubkey *out, const uint8_t *input, size_t length) {
    point parsed;

    if (out == NULL) {
        return 0;
    }
    if (input == NULL || !point_parse(&parsed, input, length)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    pubkey_store_affine(out, &parsed.x, &parsed.y);
    return 1;
}

int secp521r1_ec_pubkey_serialize(uint8_t *out, size_t *length,
                                 const secp521r1_pubkey *key, secp521r1_encoding encoding) {
    size_t capacity, required;
    point p;

    if (length == NULL) {
        return 0;
    }
    capacity = *length;
    *length = 0;
    switch (encoding) {
    case SECP521R1_EC_COMPRESSED:
        required = SECP521R1_COMPRESSED_BYTES;
        break;
    case SECP521R1_EC_UNCOMPRESSED:
        required = SECP521R1_UNCOMPRESSED_BYTES;
        break;
    default:
        return 0;
    }
    if (out == NULL || capacity < required || !pubkey_load(&p, key)) {
        return 0;
    }

    /* pubkey_load returns a validated affine point, so z is already one. */
    point_encode_affine(out, required, &p.x, &p.y);
    *length = required;
    return 1;
}

int secp521r1_ec_pubkey_negate(secp521r1_pubkey *key) {
    point p;

    if (key == NULL) {
        return 0;
    }
    if (!pubkey_load(&p, key)) {
        memset(key, 0, sizeof(*key));
        return 0;
    }
    point_negate(&p, &p);
    pubkey_store_affine(key, &p.x, &p.y);
    return 1;
}

static int pubkey_tweak(secp521r1_pubkey *key, const uint8_t *tweak, int multiply) {
    point p, adjustment;
    scalar value;

    if (key == NULL) {
        return 0;
    }
    if (tweak == NULL || !pubkey_load(&p, key) || !scalar_decode(&value, tweak)) {
        memset(key, 0, sizeof(*key));
        return 0;
    }
    if (multiply) {
        point_mul(&p, &p, &value);
    } else {
        point_mul(&adjustment, &point_generator, &value);
        point_add(&p, &p, &adjustment);
    }
    return (int)pubkey_store_point(key, &p);
}

int secp521r1_ec_pubkey_tweak_add(secp521r1_pubkey *key, const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    return pubkey_tweak(key, tweak, 0);
}

int secp521r1_ec_pubkey_tweak_mul(secp521r1_pubkey *key, const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    return pubkey_tweak(key, tweak, 1);
}

int secp521r1_ec_pubkey_combine(secp521r1_pubkey *out, const secp521r1_pubkey *const *keys, size_t count) {
    point sum = point_infinity, term;
    size_t i;

    if (out == NULL) {
        return 0;
    }
    if (keys == NULL) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    for (i = 0; i < count; ++i) {
        if (!pubkey_load(&term, keys[i])) {
            memset(out, 0, sizeof(*out));
            return 0;
        }
        point_add(&sum, &sum, &term);
    }
    return (int)pubkey_store_point(out, &sum);
}

int secp521r1_ecdh_raw(uint8_t out[SECP521R1_ECDH_BYTES], const secp521r1_pubkey *peer,
                       const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    scalar key;
    point shared;
    fe x, y;
    uint32_t valid;

    if (out == NULL) {
        return 0;
    }
    if (seckey == NULL || !pubkey_load(&shared, peer)) {
        secure_clear(out, SECP521R1_ECDH_BYTES);
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    point_mul(&shared, &shared, &key);
    valid &= point_to_affine(&x, &y, &shared);
    fe_encode(out, &x);
    mask_bytes(out, SECP521R1_ECDH_BYTES, valid);
    secure_clear(&key, sizeof(key));
    secure_clear(&shared, sizeof(shared));
    secure_clear(&x, sizeof(x));
    secure_clear(&y, sizeof(y));
    return (int)valid;
}
