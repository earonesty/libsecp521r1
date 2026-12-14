#include "nonce.h"
#include "rfc6979_p521.h"
#include "sha512.h"
#include "testutil.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static void expected_hex(uint8_t *out, size_t length, const char *hex) {
    BIGNUM *number = NULL;

    CHECK(BN_hex2bn(&number, hex) > 0);
    CHECK(BN_bn2binpad(number, out, (int)length) == (int)length);
    BN_free(number);
}

static void check_hash(void) {
    uint8_t data[513], actual[SHA512_BYTES], expected[SHA512_BYTES];
    uint32_t seed = UINT32_C(0x7dd683f1);
    unsigned length, i, digest_len;
    sha512 hash;

    test_random_bytes(data, sizeof(data), &seed);
    for (length = 0; length <= sizeof(data); ++length) {
        CHECK(EVP_Digest(data, length, expected, &digest_len, EVP_sha512(), NULL));
        CHECK(digest_len == SHA512_BYTES);
        sha512_init(&hash);
        sha512_update(&hash, NULL, 0);
        sha512_update(&hash, data, length);
        sha512_final(&hash, actual);
        CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
        sha512_init(&hash);
        for (i = 0; i < length; ++i) {
            sha512_update(&hash, data + i, 1);
        }
        sha512_final(&hash, actual);
        CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
    }
}

static void check_hmac(void) {
    static const int sizes[] = {0, 20, 64, 127, 128, 129, 300};
    uint8_t key[300], data[263], expected[SHA512_BYTES], actual[SHA512_BYTES];
    uint32_t seed = UINT32_C(0xcd9051e7);
    unsigned i, length, digest_len;
    hmac_sha512 mac;

    memset(key, 0x0b, 20);
    expected_hex(expected, sizeof(expected),
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
    hmac_sha512_init(&mac, key, 20);
    hmac_sha512_update(&mac, (const uint8_t *)"Hi There", 8);
    hmac_sha512_final(&mac, actual);
    CHECK(memcmp(actual, expected, sizeof(actual)) == 0);

    test_random_bytes(key, sizeof(key), &seed);
    test_random_bytes(data, sizeof(data), &seed);
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        for (length = 0; length <= sizeof(data); length += 7) {
            CHECK(HMAC(EVP_sha512(), key, sizes[i], data, length, expected, &digest_len) == expected);
            CHECK(digest_len == SHA512_BYTES);
            hmac_sha512_init(&mac, key, (size_t)sizes[i]);
            hmac_sha512_update(&mac, data, length / 2);
            hmac_sha512_update(&mac, data + length / 2, length - length / 2);
            hmac_sha512_final(&mac, actual);
            CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
        }
    }
}

static void check_nonce(void) {
    uint8_t key[SCALAR_BYTES], digest[SCALAR_BYTES] = {0}, actual[SCALAR_BYTES], expected[SCALAR_BYTES];
    unsigned i, digest_len;
    rfc6979_nonce nonce;

    expected_hex(key, sizeof(key), rfc6979_p521_key);
    for (i = 0; i < sizeof(rfc6979_p521_cases) / sizeof(rfc6979_p521_cases[0]); ++i) {
        const char *text = rfc6979_p521_cases[i].message;

        CHECK(EVP_Digest(text, strlen(text), digest + SCALAR_BYTES - SHA512_BYTES,
                         &digest_len, EVP_sha512(), NULL));
        CHECK(digest_len == SHA512_BYTES);
        rfc6979_nonce_init(&nonce, key, digest);
        expected_hex(expected, sizeof(expected), rfc6979_p521_cases[i].k);
        rfc6979_nonce_generate(&nonce, actual);
        CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
        if (i == 0) {
            /* Second candidate after rejecting the sample nonce, computed
             * independently with Python's hmac and hashlib. */
            expected_hex(expected, sizeof(expected), "012e8f93e03c781160333e8d65d1302f85be60585af78b9966cddf8feed6be792"
                "f6d2743409b0fcb178d07a104fd01027cc124f892d7ce47e6bfa0d38469c870b286");
            rfc6979_nonce_generate(&nonce, actual);
            CHECK(memcmp(actual, expected, sizeof(actual)) == 0);
        }
        rfc6979_nonce_clear(&nonce);
    }
}

int main(void) {
    check_hash();
    check_hmac();
    check_nonce();
    return EXIT_SUCCESS;
}
