#include "secp521r1.h"
#include "clear.h"
#include "context.h"
#include "group.h"
#include "nonce.h"

#include <string.h>

#ifdef SECP521R1_MEMCHECK
#include <valgrind/memcheck.h>
#endif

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

static uint32_t pubkey_create_from_scalar(const secp521r1_context *context, secp521r1_pubkey *out,
                                          const scalar *key) {
    point result;
    uint32_t finite;

    context_mul_generator(&result, context, key);
    finite = pubkey_store_point(out, &result);
    secure_clear(&result, sizeof(result));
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

int secp521r1_ec_pubkey_create_with_context(const secp521r1_context *context, secp521r1_pubkey *out,
                                          const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    scalar key;
    uint32_t valid;

    if (out == NULL) {
        return 0;
    }
    if (seckey == NULL) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    valid &= pubkey_create_from_scalar(context, out, &key);
    mask_bytes(out->data, sizeof(out->data), valid);
    secure_clear(&key, sizeof(key));
    return (int)valid;
}

int secp521r1_ec_pubkey_create(secp521r1_pubkey *out, const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ec_pubkey_create_with_context(NULL, out, seckey);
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

static int pubkey_cmp_valid(const secp521r1_pubkey *a, const secp521r1_pubkey *b) {
    /* Opaque keys store canonical big-endian x and y. The compressed
     * prefix orders the parity bit before the x coordinate. */
    const int parity = (a->data[2 * FE_BYTES - 1] & 1) - (b->data[2 * FE_BYTES - 1] & 1);

    return parity != 0 ? parity : memcmp(a->data, b->data, FE_BYTES);
}

int secp521r1_ec_pubkey_cmp(const secp521r1_pubkey *a, const secp521r1_pubkey *b) {
    point validated;
    const int a_valid = pubkey_load(&validated, a);
    const int b_valid = pubkey_load(&validated, b);

    if (!a_valid || !b_valid) {
        return a_valid - b_valid;
    }
    return pubkey_cmp_valid(a, b);
}

static void pubkey_sift_down(const secp521r1_pubkey **keys, size_t root, size_t count) {
    const secp521r1_pubkey *key = keys[root];

    while (root < count / 2) {
        size_t child = 2 * root + 1;

        if (child + 1 < count && pubkey_cmp_valid(keys[child], keys[child + 1]) < 0) {
            ++child;
        }
        if (pubkey_cmp_valid(key, keys[child]) >= 0) {
            break;
        }
        keys[root] = keys[child];
        root = child;
    }
    keys[root] = key;
}

int secp521r1_ec_pubkey_sort(const secp521r1_pubkey **keys, size_t count) {
    point validated;
    size_t i;

    if (keys == NULL) {
        return 0;
    }
    /* Validate every member before rearranging the array. The heap can
     * then compare the canonical encodings without reloading points. */
    for (i = 0; i < count; ++i) {
        if (!pubkey_load(&validated, keys[i])) {
            return 0;
        }
    }
    for (i = count / 2; i > 0; --i) {
        pubkey_sift_down(keys, i - 1, count);
    }
    for (i = count; i > 1; --i) {
        const secp521r1_pubkey *maximum = keys[0];

        keys[0] = keys[i - 1];
        keys[i - 1] = maximum;
        pubkey_sift_down(keys, 0, i - 1);
    }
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

static void point_add_tweak(point *p, const scalar *tweak) {
    point adjustment;

    point_mul_generator(&adjustment, tweak);
    point_add(p, p, &adjustment);
}

static int pubkey_tweak(secp521r1_pubkey *key, const uint8_t *tweak, int multiply) {
    point p;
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
        point_add_tweak(&p, &value);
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

static int xonly_pubkey_load(point *p, const secp521r1_xonly_pubkey *key) {
    secp521r1_pubkey full;

    if (key == NULL) {
        return 0;
    }
    memcpy(full.data, key->data, sizeof(full.data));
    return pubkey_load(p, &full) && fe_is_odd(&p->y) == 0;
}

int secp521r1_xonly_pubkey_parse(secp521r1_xonly_pubkey *out, const uint8_t input[SECP521R1_XONLY_BYTES]) {
    uint8_t compressed[POINT_COMPRESSED_BYTES] = {2};
    secp521r1_pubkey full;
    int valid;

    if (out == NULL) {
        return 0;
    }
    if (input == NULL) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    memcpy(compressed + 1, input, SECP521R1_XONLY_BYTES);
    valid = secp521r1_ec_pubkey_parse(&full, compressed, sizeof(compressed));
    memcpy(out->data, full.data, sizeof(out->data));
    return valid;
}

int secp521r1_xonly_pubkey_serialize(uint8_t out[SECP521R1_XONLY_BYTES], const secp521r1_xonly_pubkey *key) {
    point p;

    if (out == NULL) {
        return 0;
    }
    if (!xonly_pubkey_load(&p, key)) {
        memset(out, 0, SECP521R1_XONLY_BYTES);
        return 0;
    }
    fe_encode(out, &p.x);
    return 1;
}

int secp521r1_xonly_pubkey_from_pubkey(secp521r1_xonly_pubkey *out, int *parity, const secp521r1_pubkey *key) {
    point p;
    uint32_t odd;
    fe negated;

    if (parity != NULL) {
        *parity = 0;
    }
    if (out == NULL) {
        return 0;
    }
    if (!pubkey_load(&p, key)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    odd = fe_is_odd(&p.y);
    fe_negate(&negated, &p.y);
    fe_select(&p.y, &p.y, &negated, odd);
    fe_encode(out->data, &p.x);
    fe_encode(out->data + FE_BYTES, &p.y);
    if (parity != NULL) {
        *parity = (int)odd;
    }
    return 1;
}

int secp521r1_xonly_pubkey_cmp(const secp521r1_xonly_pubkey *a, const secp521r1_xonly_pubkey *b) {
    uint8_t a_x[SECP521R1_XONLY_BYTES], b_x[SECP521R1_XONLY_BYTES];
    const int a_valid = secp521r1_xonly_pubkey_serialize(a_x, a);
    const int b_valid = secp521r1_xonly_pubkey_serialize(b_x, b);

    return a_valid == b_valid ? memcmp(a_x, b_x, sizeof(a_x)) : a_valid - b_valid;
}

int secp521r1_xonly_pubkey_tweak_add(secp521r1_pubkey *out, const secp521r1_xonly_pubkey *key,
                                    const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    point p;
    scalar adjustment;

    if (out == NULL) {
        return 0;
    }
    if (tweak == NULL || !xonly_pubkey_load(&p, key) || !scalar_decode(&adjustment, tweak)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    point_add_tweak(&p, &adjustment);
    return (int)pubkey_store_point(out, &p);
}

int secp521r1_xonly_pubkey_tweak_add_check(const uint8_t x[SECP521R1_XONLY_BYTES], int parity,
                                          const secp521r1_xonly_pubkey *key,
                                          const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    secp521r1_pubkey full;

    return x != NULL && secp521r1_xonly_pubkey_tweak_add(&full, key, tweak)
        && memcmp(full.data, x, SECP521R1_XONLY_BYTES) == 0
        && (int)(full.data[sizeof(full.data) - 1] & 1u) == parity;
}

void secp521r1_keypair_clear(secp521r1_keypair *keypair) {
    if (keypair != NULL) {
        secure_clear(keypair, sizeof(*keypair));
    }
}

static int keypair_store(const secp521r1_context *context, secp521r1_keypair *out,
                          const scalar *key, uint32_t valid) {
    secp521r1_pubkey pubkey;

    valid &= pubkey_create_from_scalar(context, &pubkey, key);
    scalar_encode(out->data, key);
    memcpy(out->data + SECP521R1_SECKEY_BYTES, pubkey.data, sizeof(pubkey.data));
    mask_bytes(out->data, sizeof(out->data), valid);
    return (int)valid;
}

int secp521r1_keypair_create_with_context(const secp521r1_context *context, secp521r1_keypair *out,
                                          const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    scalar key;
    uint32_t valid;
    int result;

    if (out == NULL || seckey == NULL) {
        secp521r1_keypair_clear(out);
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    result = keypair_store(context, out, &key, valid);
    secure_clear(&key, sizeof(key));
    return result;
}

int secp521r1_keypair_create(secp521r1_keypair *out, const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_keypair_create_with_context(NULL, out, seckey);
}

int secp521r1_keypair_sec(uint8_t out[SECP521R1_SECKEY_BYTES], const secp521r1_keypair *keypair) {
    uint32_t valid;

    if (out == NULL) {
        return 0;
    }
    if (keypair == NULL) {
        secure_clear(out, SECP521R1_SECKEY_BYTES);
        return 0;
    }
    valid = (uint32_t)secp521r1_ec_seckey_verify(keypair->data);
    memmove(out, keypair->data, SECP521R1_SECKEY_BYTES);
    mask_bytes(out, SECP521R1_SECKEY_BYTES, valid);
    return (int)valid;
}

int secp521r1_keypair_pub(secp521r1_pubkey *out, const secp521r1_keypair *keypair) {
    point p;

    if (out == NULL) {
        return 0;
    }
    if (keypair != NULL) {
        memmove(out->data, keypair->data + SECP521R1_SECKEY_BYTES, sizeof(out->data));
        if (pubkey_load(&p, out)) {
            return 1;
        }
    }
    memset(out, 0, sizeof(*out));
    return 0;
}

int secp521r1_keypair_xonly_pub(secp521r1_xonly_pubkey *out, int *parity, const secp521r1_keypair *keypair) {
    secp521r1_pubkey full;

    if (keypair == NULL) {
        return secp521r1_xonly_pubkey_from_pubkey(out, parity, NULL);
    }
    memcpy(full.data, keypair->data + SECP521R1_SECKEY_BYTES, sizeof(full.data));
    return secp521r1_xonly_pubkey_from_pubkey(out, parity, &full);
}

int secp521r1_keypair_xonly_tweak_add_with_context(const secp521r1_context *context, secp521r1_keypair *keypair,
                                                   const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    scalar key, negated, adjustment;
    uint32_t valid, odd;
    int result;

    if (keypair == NULL || tweak == NULL) {
        secp521r1_keypair_clear(keypair);
        return 0;
    }
    valid = secret_key_decode(&key, keypair->data);
    valid &= scalar_decode(&adjustment, tweak);
    odd = keypair->data[sizeof(keypair->data) - 1] & 1u;
    scalar_negate(&negated, &key);
    scalar_select(&key, &key, &negated, odd);
    scalar_add(&key, &key, &adjustment);
    valid &= scalar_is_zero(&key) ^ 1u;
    result = keypair_store(context, keypair, &key, valid);
    secure_clear(&key, sizeof(key));
    secure_clear(&negated, sizeof(negated));
    secure_clear(&adjustment, sizeof(adjustment));
    return result;
}

int secp521r1_keypair_xonly_tweak_add(secp521r1_keypair *keypair, const uint8_t tweak[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_keypair_xonly_tweak_add_with_context(NULL, keypair, tweak);
}

static int ecdh_coordinates(fe *x, fe *y, uint32_t *valid, const secp521r1_context *context,
                            const secp521r1_pubkey *peer, const uint8_t *seckey) {
    const scalar one = {{1}};
    scalar key;
    point shared;

    if (seckey == NULL || !pubkey_load(&shared, peer)) {
        return 0;
    }
    *valid = secret_key_decode(&key, seckey);
    /* As in libsecp256k1, run the same path with a valid substitute key
     * so a caller's derivation can always consume a finite point. */
    scalar_select(&key, &one, &key, *valid);
    context_mul_peer(&shared, context, &shared, &key);
    *valid &= point_to_affine(x, y, &shared);
    secure_clear(&key, sizeof(key));
    secure_clear(&shared, sizeof(shared));
    return 1;
}

int secp521r1_ecdh_raw_with_context(const secp521r1_context *context, uint8_t out[SECP521R1_ECDH_BYTES],
                                   const secp521r1_pubkey *peer, const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    fe x;
    uint32_t valid;

    if (out == NULL) {
        return 0;
    }
    if (!ecdh_coordinates(&x, NULL, &valid, context, peer, seckey)) {
        secure_clear(out, SECP521R1_ECDH_BYTES);
        return 0;
    }
    fe_encode(out, &x);
    mask_bytes(out, SECP521R1_ECDH_BYTES, valid);
    secure_clear(&x, sizeof(x));
    return (int)valid;
}

int secp521r1_ecdh_raw(uint8_t out[SECP521R1_ECDH_BYTES], const secp521r1_pubkey *peer,
                       const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ecdh_raw_with_context(NULL, out, peer, seckey);
}

int secp521r1_ecdh_derive_with_context(const secp521r1_context *context, uint8_t *out, size_t out_len,
                                      const secp521r1_pubkey *peer, const uint8_t seckey[SECP521R1_SECKEY_BYTES],
                                      secp521r1_ecdh_derive_function derive, void *data) {
    fe x, y;
    uint8_t x_bytes[SECP521R1_ECDH_BYTES], y_bytes[SECP521R1_ECDH_BYTES];
    uint32_t valid;

    if (out == NULL || out_len == 0) {
        return 0;
    }
    if (derive == NULL || !ecdh_coordinates(&x, &y, &valid, context, peer, seckey)) {
        secure_clear(out, out_len);
        return 0;
    }
    fe_encode(x_bytes, &x);
    fe_encode(y_bytes, &y);
    secure_clear(&x, sizeof(x));
    secure_clear(&y, sizeof(y));
    /* The callback can fail after writing only part of the output. */
    memset(out, 0, out_len);
    valid &= (uint32_t)(derive(out, out_len, x_bytes, y_bytes, data) == 1);
    mask_bytes(out, out_len, valid);
    secure_clear(x_bytes, sizeof(x_bytes));
    secure_clear(y_bytes, sizeof(y_bytes));
    return (int)valid;
}

int secp521r1_ecdh_derive(uint8_t *out, size_t out_len, const secp521r1_pubkey *peer,
                         const uint8_t seckey[SECP521R1_SECKEY_BYTES],
                         secp521r1_ecdh_derive_function derive, void *data) {
    return secp521r1_ecdh_derive_with_context(NULL, out, out_len, peer, seckey, derive, data);
}

static uint32_t signature_decode(scalar *r, scalar *s, const uint8_t *encoded) {
    uint32_t valid = secret_key_decode(r, encoded);

    return valid & secret_key_decode(s, encoded + SCALAR_BYTES);
}

static int signature_load(scalar *r, scalar *s, const secp521r1_ecdsa_signature *signature) {
    return signature != NULL && signature_decode(r, s, signature->data);
}

static void signature_store(secp521r1_ecdsa_signature *out, const scalar *r, const scalar *s) {
    scalar_encode(out->data, r);
    scalar_encode(out->data + SCALAR_BYTES, s);
}

int secp521r1_ecdsa_signature_parse_compact(secp521r1_ecdsa_signature *out,
                                           const uint8_t input[SECP521R1_COMPACT_SIGNATURE_BYTES]) {
    scalar r, s;

    if (out == NULL) {
        return 0;
    }
    if (input == NULL || !signature_decode(&r, &s, input)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    memmove(out->data, input, sizeof(out->data));
    return 1;
}

int secp521r1_ecdsa_signature_serialize_compact(uint8_t out[SECP521R1_COMPACT_SIGNATURE_BYTES],
                                                const secp521r1_ecdsa_signature *signature) {
    scalar r, s;

    if (out == NULL) {
        return 0;
    }
    if (!signature_load(&r, &s, signature)) {
        memset(out, 0, SECP521R1_COMPACT_SIGNATURE_BYTES);
        return 0;
    }
    memmove(out, signature->data, sizeof(signature->data));
    return 1;
}

static uint32_t scalar_normalize_s(scalar *s) {
    scalar negative;
    const uint32_t high = scalar_is_high(s);

    scalar_negate(&negative, s);
    scalar_select(s, s, &negative, high);
    secure_clear(&negative, sizeof(negative));
    return high;
}

int secp521r1_ecdsa_signature_normalize(secp521r1_ecdsa_signature *out,
                                        const secp521r1_ecdsa_signature *signature) {
    scalar r, s;
    uint32_t high;

    if (!signature_load(&r, &s, signature)) {
        if (out != NULL) {
            memset(out, 0, sizeof(*out));
        }
        return 0;
    }
    high = scalar_normalize_s(&s);
    if (out != NULL) {
        signature_store(out, &r, &s);
    }
    return (int)high;
}

/* Convert to the ECDSA message scalar and keep the big-endian integer
 * for callers that also need its bits2octets encoding. */
static void digest_scalar(scalar *out, uint8_t encoded[SCALAR_BYTES],
                          const uint8_t *digest, size_t digest_len) {
    if (digest_len < SCALAR_BYTES) {
        const size_t padding = SCALAR_BYTES - digest_len;

        memset(encoded, 0, padding);
        memcpy(encoded + padding, digest, digest_len);
    } else {
        scalar_truncate_521(encoded, digest);
    }
    scalar_decode_reduce(out, encoded);
}

static uint32_t point_x_scalar(scalar *out, uint32_t *recovery_id, const point *p) {
    uint8_t encoded[FE_BYTES];
    fe x, y;
    const uint32_t finite = point_to_affine(&x, &y, p);

    fe_encode(encoded, &x);
    if (recovery_id != NULL) {
        const uint32_t canonical = scalar_decode_reduce_check(out, encoded);

        *recovery_id = ((canonical ^ 1u) << 1) | fe_is_odd(&y);
    } else {
        scalar_decode_reduce(out, encoded);
    }
    secure_clear(encoded, sizeof(encoded));
    secure_clear(&x, sizeof(x));
    secure_clear(&y, sizeof(y));
    return finite;
}

static uint32_t sign_candidate(const secp521r1_context *context, scalar *r, scalar *s,
                               uint32_t *recovery_id, const scalar *key, const scalar *digest,
                               const scalar *k) {
    point ephemeral;
    scalar inverse;
    uint32_t finite;

    context_mul_generator(&ephemeral, context, k);
    finite = point_x_scalar(r, recovery_id, &ephemeral);
    scalar_inverse(&inverse, k);
    scalar_mul(s, r, key);
    scalar_add(s, s, digest);
    scalar_mul(s, s, &inverse);
    secure_clear(&inverse, sizeof(inverse));
    secure_clear(&ephemeral, sizeof(ephemeral));
    return finite & (scalar_is_zero(r) ^ 1u) & (scalar_is_zero(s) ^ 1u);
}

static int disclose_retry_result(uint32_t flag) {
    /* The retry decision exposes only an exceptional failure.
     * It occurs when k is outside [1,n-1] or a signature component is
     * zero. Keep secret-key validity out of this decision. */
#ifdef SECP521R1_MEMCHECK
    VALGRIND_MAKE_MEM_DEFINED(&flag, sizeof(flag));
#endif
    return (int)flag;
}

static int ecdsa_sign(
    const secp521r1_context *context, secp521r1_ecdsa_signature *out, int *recovery_id,
    const uint8_t *digest, size_t digest_len, const uint8_t seckey[SECP521R1_SECKEY_BYTES],
    secp521r1_ecdsa_nonce_fn nonce_fn, void *data) {
    enum { NONCE_ATTEMPT_LIMIT = 128 };
    static const uint8_t one[SCALAR_BYTES] = {[SCALAR_BYTES - 1] = 1};
    uint8_t key_octets[SCALAR_BYTES], candidate[SCALAR_BYTES], digest_octets[SCALAR_BYTES];
    scalar key, fallback, message, k, r, s;
    rfc6979_nonce nonce;
    unsigned int attempt = 0;
    int signed_ok = 0;
    uint32_t valid, candidate_id = 0;

    if (recovery_id != NULL) {
        *recovery_id = 0;
    }
    if (out == NULL) {
        return 0;
    }
    if (digest == NULL || digest_len == 0 || seckey == NULL) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    valid = secret_key_decode(&key, seckey);
    scalar_decode_reduce(&fallback, one);
    scalar_select(&key, &fallback, &key, valid);
    scalar_encode(key_octets, &key);
    digest_scalar(&message, digest_octets, digest, digest_len);
    if (digest_len >= SCALAR_BYTES) {
        /* Shorter inputs fit below n. Reduce longer inputs for bits2octets. */
        scalar_encode(digest_octets, &message);
    }
    if (nonce_fn == NULL) {
        rfc6979_nonce_init(&nonce, key_octets, digest_octets);
    }
    while (attempt < NONCE_ATTEMPT_LIMIT) {
        if (nonce_fn == NULL) {
            rfc6979_nonce_generate(&nonce, candidate);
        } else {
            memset(candidate, 0, sizeof(candidate));
            if (!nonce_fn(candidate, digest_octets, key_octets, attempt++, data)) {
                break;
            }
        }
        if (disclose_retry_result(secret_key_decode(&k, candidate)) &&
            disclose_retry_result(sign_candidate(context, &r, &s,
                                  recovery_id != NULL ? &candidate_id : NULL, &key, &message, &k))) {
            signed_ok = 1;
            break;
        }
    }
    if (signed_ok) {
        const uint32_t high_s = scalar_normalize_s(&s);

        if (recovery_id != NULL) {
            *recovery_id = (int)((candidate_id ^ high_s) & limbs_mask(valid));
        }
        signature_store(out, &r, &s);
        mask_bytes(out->data, sizeof(out->data), valid);
    } else {
        memset(out, 0, sizeof(*out));
        valid = 0;
    }

    rfc6979_nonce_clear(&nonce);
    secure_clear(candidate, sizeof(candidate));
    secure_clear(key_octets, sizeof(key_octets));
    secure_clear(digest_octets, sizeof(digest_octets));
    secure_clear(&message, sizeof(message));
    secure_clear(&key, sizeof(key));
    secure_clear(&k, sizeof(k));
    secure_clear(&r, sizeof(r));
    secure_clear(&s, sizeof(s));
    return (int)valid;
}

int secp521r1_ecdsa_sign_digest_with_nonce(
    const secp521r1_context *context, secp521r1_ecdsa_signature *out, int *recovery_id,
    const uint8_t *digest, size_t digest_len, const uint8_t seckey[SECP521R1_SECKEY_BYTES],
    secp521r1_ecdsa_nonce_fn nonce_fn, void *data) {
    return ecdsa_sign(context, out, recovery_id, digest, digest_len, seckey, nonce_fn, data);
}

int secp521r1_ecdsa_sign_sha512(secp521r1_ecdsa_signature *out, const uint8_t digest[SECP521R1_SHA512_BYTES],
                               const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ecdsa_sign_sha512_with_context(NULL, out, digest, seckey);
}

int secp521r1_ecdsa_sign_sha512_with_context(const secp521r1_context *context,
                                            secp521r1_ecdsa_signature *out,
                                            const uint8_t digest[SECP521R1_SHA512_BYTES],
                                            const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ecdsa_sign_digest_with_context(context, out, digest, SHA512_BYTES, seckey);
}

int secp521r1_ecdsa_sign_digest(secp521r1_ecdsa_signature *out, const uint8_t *digest,
                               size_t digest_len, const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ecdsa_sign_digest_with_context(NULL, out, digest, digest_len, seckey);
}

int secp521r1_ecdsa_sign_digest_with_context(const secp521r1_context *context,
                                            secp521r1_ecdsa_signature *out, const uint8_t *digest,
                                            size_t digest_len, const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return ecdsa_sign(context, out, NULL, digest, digest_len, seckey, NULL, NULL);
}

int secp521r1_ecdsa_sign_recoverable_sha512(secp521r1_ecdsa_signature *out, int *recovery_id,
                                           const uint8_t digest[SECP521R1_SHA512_BYTES],
                                           const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ecdsa_sign_recoverable_sha512_with_context(NULL, out, recovery_id, digest, seckey);
}

int secp521r1_ecdsa_sign_recoverable_sha512_with_context(const secp521r1_context *context,
    secp521r1_ecdsa_signature *out, int *recovery_id, const uint8_t digest[SECP521R1_SHA512_BYTES],
    const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ecdsa_sign_recoverable_digest_with_context(context, out, recovery_id, digest,
                                                                SHA512_BYTES, seckey);
}

int secp521r1_ecdsa_sign_recoverable_digest(secp521r1_ecdsa_signature *out, int *recovery_id,
                                           const uint8_t *digest, size_t digest_len,
                                           const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    return secp521r1_ecdsa_sign_recoverable_digest_with_context(NULL, out, recovery_id, digest,
                                                                digest_len, seckey);
}

int secp521r1_ecdsa_sign_recoverable_digest_with_context(const secp521r1_context *context,
    secp521r1_ecdsa_signature *out, int *recovery_id, const uint8_t *digest, size_t digest_len,
    const uint8_t seckey[SECP521R1_SECKEY_BYTES]) {
    if (recovery_id == NULL) {
        if (out != NULL) {
            memset(out, 0, sizeof(*out));
        }
        return 0;
    }
    return ecdsa_sign(context, out, recovery_id, digest, digest_len, seckey, NULL, NULL);
}

static int point_x_matches(const point *p, const uint8_t encoded[FE_BYTES]) {
    fe x;

    if (!fe_decode(&x, encoded)) {
        return 0;
    }
    fe_mul(&x, &x, &p->z);
    return (int)fe_equal(&x, &p->x);
}

int secp521r1_ecdsa_verify_sha512(const secp521r1_ecdsa_signature *signature,
                                  const uint8_t digest[SECP521R1_SHA512_BYTES],
                                  const secp521r1_pubkey *key) {
    return secp521r1_ecdsa_verify_digest(signature, digest, SHA512_BYTES, key);
}

int secp521r1_ecdsa_verify_digest(const secp521r1_ecdsa_signature *signature, const uint8_t *digest,
                                  size_t digest_len, const secp521r1_pubkey *key) {
    uint8_t encoded[FE_BYTES];
    scalar r, s, u, v;
    point q, sum;

    if (digest == NULL || digest_len == 0 ||
        !signature_load(&r, &s, signature) || scalar_is_high(&s) || !pubkey_load(&q, key)) {
        return 0;
    }
    digest_scalar(&u, encoded, digest, digest_len);
    scalar_inverse(&s, &s);
    scalar_mul(&u, &u, &s);
    scalar_mul(&v, &r, &s);
    point_mul_double_var(&sum, &u, &q, &v);
    if (point_is_infinity(&sum)) {
        return 0;
    }
    /* The affine x is X/Z. Since p < 2n, the only candidates are r
     * and r+n below p. The latter is tested only after an r mismatch. */
    scalar_encode(encoded, &r);
    if (point_x_matches(&sum, encoded)) {
        return 1;
    }
    scalar_encode_plus_order(encoded, &r);
    return point_x_matches(&sum, encoded);
}

int secp521r1_ecdsa_recover_sha512(secp521r1_pubkey *out, const secp521r1_ecdsa_signature *signature,
                                   int recovery_id, const uint8_t digest[SECP521R1_SHA512_BYTES]) {
    return secp521r1_ecdsa_recover_digest(out, signature, recovery_id, digest, SHA512_BYTES);
}

int secp521r1_ecdsa_recover_digest(secp521r1_pubkey *out, const secp521r1_ecdsa_signature *signature,
                                   int recovery_id, const uint8_t *digest, size_t digest_len) {
    uint8_t encoded[POINT_COMPRESSED_BYTES];
    scalar r, s, u, v;
    point ephemeral, recovered;

    if (out == NULL) {
        return 0;
    }
    if (digest == NULL || digest_len == 0 || (unsigned)recovery_id > 3u ||
        !signature_load(&r, &s, signature)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    encoded[0] = (uint8_t)(2 | (recovery_id & 1));
    if ((recovery_id & 2) != 0) {
        scalar_encode_plus_order(encoded + 1, &r);
    } else {
        scalar_encode(encoded + 1, &r);
    }
    if (!point_parse(&ephemeral, encoded, sizeof(encoded))) {
        memset(out, 0, sizeof(*out));
        return 0;
    }

    /* SEC 1 section 4.1.6. Since the curve has cofactor one, a
     * validated finite point is already in the subgroup of order n. */
    digest_scalar(&u, encoded, digest, digest_len);
    scalar_inverse(&r, &r);
    scalar_mul(&u, &u, &r);
    scalar_negate(&u, &u);
    scalar_mul(&v, &s, &r);
    point_mul_double_var(&recovered, &u, &ephemeral, &v);
    return (int)pubkey_store_point(out, &recovered);
}
