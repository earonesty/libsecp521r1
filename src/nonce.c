#include "nonce.h"
#include "clear.h"

#include <string.h>

static void nonce_update_value(rfc6979_nonce *nonce) {
    hmac_sha512 mac;

    hmac_sha512_init(&mac, nonce->key, sizeof(nonce->key));
    hmac_sha512_update(&mac, nonce->value, sizeof(nonce->value));
    hmac_sha512_final(&mac, nonce->value);
}

static void nonce_update_key(rfc6979_nonce *nonce, uint8_t tag, const uint8_t *seed, size_t length) {
    hmac_sha512 mac;

    hmac_sha512_init(&mac, nonce->key, sizeof(nonce->key));
    hmac_sha512_update(&mac, nonce->value, sizeof(nonce->value));
    hmac_sha512_update(&mac, &tag, 1);
    hmac_sha512_update(&mac, seed, length);
    hmac_sha512_final(&mac, nonce->key);
    nonce_update_value(nonce);
}

void rfc6979_nonce_init(rfc6979_nonce *nonce, const uint8_t seckey[SCALAR_BYTES],
                        const uint8_t digest[SHA512_BYTES]) {
    uint8_t seed[2 * SCALAR_BYTES] = {0};

    memset(nonce->key, 0, sizeof(nonce->key));
    memset(nonce->value, 1, sizeof(nonce->value));
    nonce->retry = 0;
    memcpy(seed, seckey, SCALAR_BYTES);
    /* The digest is 512 bits, less than n. bits2octets pads it with two zero bytes. */
    memcpy(seed + sizeof(seed) - SHA512_BYTES, digest, SHA512_BYTES);
    nonce_update_key(nonce, 0, seed, sizeof(seed));
    nonce_update_key(nonce, 1, seed, sizeof(seed));
    secure_clear(seed, sizeof(seed));
}

void rfc6979_nonce_generate(rfc6979_nonce *nonce, uint8_t out[SCALAR_BYTES]) {
    uint8_t candidate[SCALAR_BYTES];
    unsigned i;

    if (nonce->retry) {
        nonce_update_key(nonce, 0, NULL, 0);
    }
    nonce_update_value(nonce);
    memcpy(candidate, nonce->value, SHA512_BYTES);
    nonce_update_value(nonce);
    memcpy(candidate + SHA512_BYTES, nonce->value, SCALAR_BYTES - SHA512_BYTES);

    /* bits2int keeps the leftmost 521 of these 528 bits. */
    out[0] = candidate[0] >> 7;
    for (i = 1; i < SCALAR_BYTES; ++i) {
        out[i] = (uint8_t)((candidate[i - 1] << 1) | (candidate[i] >> 7));
    }
    nonce->retry = 1;
    secure_clear(candidate, sizeof(candidate));
}

void rfc6979_nonce_clear(rfc6979_nonce *nonce) {
    secure_clear(nonce, sizeof(*nonce));
}
