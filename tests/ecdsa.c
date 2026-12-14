#include "secp521r1.h"
#include "rfc6979_p521.h"
#include "testutil.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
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

static int supply_vector_nonce(uint8_t nonce[SECP521R1_SECKEY_BYTES],
                               const uint8_t message[SECP521R1_SECKEY_BYTES],
                               const uint8_t key[SECP521R1_SECKEY_BYTES], unsigned int attempt, void *data) {
    (void)message;
    (void)key;
    CHECK(attempt == 0);
    memcpy(nonce, data, SECP521R1_SECKEY_BYTES);
    return 1;
}

static void openssl_verify(const secp521r1_pubkey *key, const uint8_t *digest,
                            size_t digest_len, const EVP_MD *md, const uint8_t *compact) {
    char curve[] = "secp521r1";
    uint8_t encoded[SECP521R1_UNCOMPRESSED_BYTES], der[SECP521R1_DER_SIGNATURE_MAX_BYTES], *der_ptr = der;
    uint8_t serialized[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    size_t serialized_size = sizeof(serialized);
    secp521r1_ecdsa_signature parsed, round_trip;
    size_t outlen = sizeof(encoded);
    EVP_PKEY *provider_key = NULL;
    EVP_PKEY_CTX *setup = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL), *verify;
    ECDSA_SIG *signature = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(compact, SECP521R1_SECKEY_BYTES, NULL);
    BIGNUM *s = BN_bin2bn(compact + SECP521R1_SECKEY_BYTES, SECP521R1_SECKEY_BYTES, NULL);
    int der_length;
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, curve, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, encoded, sizeof(encoded)),
        OSSL_PARAM_END
    };

    CHECK(setup != NULL && signature != NULL && r != NULL && s != NULL);
    CHECK(secp521r1_ec_pubkey_serialize(encoded, &outlen, key, SECP521R1_EC_UNCOMPRESSED));
    CHECK(EVP_PKEY_fromdata_init(setup) > 0);
    CHECK(EVP_PKEY_fromdata(setup, &provider_key, EVP_PKEY_PUBLIC_KEY, params) > 0);
    verify = EVP_PKEY_CTX_new(provider_key, NULL);
    CHECK(verify != NULL);
    CHECK(ECDSA_SIG_set0(signature, r, s));
    der_length = i2d_ECDSA_SIG(signature, NULL);
    CHECK(der_length > 0 && (size_t)der_length <= sizeof(der));
    CHECK(i2d_ECDSA_SIG(signature, &der_ptr) == der_length);
    CHECK(secp521r1_ecdsa_signature_parse_compact(&parsed, compact));
    CHECK(secp521r1_ecdsa_signature_serialize_der(serialized, &serialized_size, &parsed));
    CHECK(serialized_size == (size_t)der_length);
    CHECK(memcmp(serialized, der, serialized_size) == 0);
    CHECK(secp521r1_ecdsa_signature_parse_der(&round_trip, der, (size_t)der_length));
    CHECK(memcmp(&parsed, &round_trip, sizeof(parsed)) == 0);
    CHECK(EVP_PKEY_verify_init(verify) > 0);
    if (md != NULL) {
        CHECK(EVP_PKEY_CTX_set_signature_md(verify, md) > 0);
    }
    CHECK(EVP_PKEY_verify(verify, der, (size_t)der_length, digest, digest_len) == 1);

    ECDSA_SIG_free(signature);
    EVP_PKEY_CTX_free(verify);
    EVP_PKEY_free(provider_key);
    EVP_PKEY_CTX_free(setup);
}

static void check_vectors(const EC_GROUP *group) {
    uint8_t key[SECP521R1_SECKEY_BYTES], digest[SECP521R1_SHA512_BYTES], nonce[SECP521R1_SECKEY_BYTES];
    uint8_t expected[SECP521R1_COMPACT_SIGNATURE_BYTES], actual[SECP521R1_COMPACT_SIGNATURE_BYTES];
    const unsigned half = SECP521R1_SECKEY_BYTES;
    secp521r1_ecdsa_signature signed_msg, canonical, original, again;
    secp521r1_pubkey public_key, recovered;
    EC_POINT *ephemeral = EC_POINT_new(group);
    const BIGNUM *order = EC_GROUP_get0_order(group);
    unsigned i, length;
    BIGNUM *s = BN_new(), *k = NULL, *x = BN_new(), *y = BN_new();

    CHECK(s != NULL && x != NULL && y != NULL && ephemeral != NULL);
    expected_hex(key, sizeof(key), rfc6979_p521_key);
    CHECK(secp521r1_ec_pubkey_create(&public_key, key));
    for (i = 0; i < sizeof(rfc6979_p521_cases) / sizeof(rfc6979_p521_cases[0]); ++i) {
        const char *text = rfc6979_p521_cases[i].message;
        int recovery_id, expected_id;

        CHECK(EVP_Digest(text, strlen(text), digest, &length, EVP_sha512(), NULL));
        CHECK(length == SECP521R1_SHA512_BYTES);
        expected_hex(expected, half, rfc6979_p521_cases[i].r);
        expected_hex(expected + half, half, rfc6979_p521_cases[i].s);
        CHECK(secp521r1_ecdsa_signature_parse_compact(&original, expected));
        CHECK(secp521r1_ecdsa_verify_sha512(&original, digest, &public_key) == (i == 0));
        openssl_verify(&public_key, digest, sizeof(digest), EVP_sha512(), expected);
        CHECK(BN_hex2bn(&k, rfc6979_p521_cases[i].k) > 0);
        CHECK(EC_POINT_mul(group, ephemeral, k, NULL, NULL, NULL));
        CHECK(EC_POINT_get_affine_coordinates(group, ephemeral, x, y, NULL));
        expected_id = (BN_cmp(x, order) >= 0 ? 2 : 0) | BN_is_odd(y);
        CHECK(secp521r1_ecdsa_recover_sha512(&recovered, &original, expected_id, digest));
        CHECK(memcmp(&recovered, &public_key, sizeof(recovered)) == 0);
        CHECK(secp521r1_ecdsa_signature_normalize(NULL, &original) == (i != 0));
        CHECK(secp521r1_ecdsa_signature_normalize(&canonical, &original) == (i != 0));
        if (i != 0) {
            CHECK(BN_bin2bn(expected + half, (int)half, s) != NULL);
            CHECK(BN_sub(s, order, s));
            CHECK(BN_bn2binpad(s, expected + half, (int)half) == (int)half);
        }
        CHECK(secp521r1_ecdsa_sign_sha512(&signed_msg, digest, key));
        CHECK(secp521r1_ecdsa_sign_recoverable_sha512(&again, &recovery_id, digest, key));
        CHECK(recovery_id == (expected_id ^ (i != 0)));
        CHECK(secp521r1_ecdsa_recover_sha512(&recovered, &again, recovery_id, digest));
        CHECK(memcmp(&recovered, &public_key, sizeof(recovered)) == 0);
        CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &signed_msg));
        CHECK(memcmp(actual, expected, sizeof(expected)) == 0);
        CHECK(memcmp(&signed_msg, &again, sizeof(again)) == 0);
        CHECK(memcmp(&signed_msg, &canonical, sizeof(canonical)) == 0);
        CHECK(secp521r1_ecdsa_verify_sha512(&signed_msg, digest, &public_key));
        CHECK(BN_bn2binpad(k, nonce, sizeof(nonce)) == sizeof(nonce));
        CHECK(secp521r1_ecdsa_sign_digest_with_nonce(NULL, &again, &recovery_id, digest, sizeof(digest),
                                                     key, supply_vector_nonce, nonce));
        CHECK(recovery_id == (expected_id ^ (i != 0)));
        CHECK(secp521r1_ecdsa_signature_serialize_compact(actual, &again));
        CHECK(memcmp(actual, expected, sizeof(expected)) == 0);
        openssl_verify(&public_key, digest, sizeof(digest), EVP_sha512(), actual);
        digest[0] ^= 1;
        CHECK(!secp521r1_ecdsa_verify_sha512(&signed_msg, digest, &public_key));
    }
    BN_free(y);
    BN_free(x);
    BN_free(k);
    BN_free(s);
    EC_POINT_free(ephemeral);
}

static void check_failures(const BIGNUM *order) {
    uint8_t key[SECP521R1_SECKEY_BYTES] = {0}, digest[SECP521R1_SHA512_BYTES] = {0};
    uint8_t encoded[SECP521R1_COMPACT_SIGNATURE_BYTES] = {0}, zeros[sizeof(encoded)] = {0};
    secp521r1_ecdsa_signature signature;
    secp521r1_pubkey public_key;

    memset(&signature, 0xff, sizeof(signature));
    CHECK(!secp521r1_ecdsa_sign_sha512(&signature, digest, key));
    CHECK(memcmp(signature.data, zeros, sizeof(zeros)) == 0);
    CHECK(!secp521r1_ecdsa_sign_sha512(&signature, NULL, key));
    CHECK(!secp521r1_ecdsa_sign_sha512(&signature, digest, NULL));
    CHECK(!secp521r1_ecdsa_sign_sha512(NULL, digest, key));
    CHECK(!secp521r1_ecdsa_signature_parse_compact(&signature, encoded));
    CHECK(!secp521r1_ecdsa_signature_parse_compact(&signature, NULL));
    CHECK(!secp521r1_ecdsa_signature_parse_compact(NULL, encoded));
    CHECK(!secp521r1_ecdsa_signature_serialize_compact(encoded, &signature));
    CHECK(!secp521r1_ecdsa_signature_serialize_compact(NULL, &signature));
    CHECK(!secp521r1_ecdsa_signature_normalize(NULL, &signature));
    CHECK(!secp521r1_ecdsa_signature_normalize(&signature, &signature));
    CHECK(!secp521r1_ecdsa_verify_sha512(&signature, NULL, &public_key));
    CHECK(!secp521r1_ecdsa_verify_sha512(NULL, digest, &public_key));

    CHECK(BN_bn2binpad(order, encoded, SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    encoded[sizeof(encoded) - 1] = 1;
    CHECK(!secp521r1_ecdsa_signature_parse_compact(&signature, encoded));
    --encoded[SECP521R1_SECKEY_BYTES - 1];
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, encoded));
    CHECK(secp521r1_ecdsa_signature_serialize_compact(signature.data, &signature));
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, signature.data));

    /* r=n-1, s=1, digest=1 and public point G give an infinity sum. */
    key[sizeof(key) - 1] = 1;
    digest[sizeof(digest) - 1] = 1;
    CHECK(secp521r1_ec_pubkey_create(&public_key, key));
    CHECK(!secp521r1_ecdsa_verify_sha512(&signature, digest, &public_key));
    CHECK(!secp521r1_ecdsa_verify_sha512(&signature, digest, NULL));
}

static void check_random(void) {
    uint8_t key[SECP521R1_SECKEY_BYTES] = {0}, digest[SECP521R1_SHA512_BYTES];
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES];
    secp521r1_ecdsa_signature sig;
    secp521r1_pubkey public_key;
    uint32_t state = UINT32_C(0x21ba0104);
    unsigned i;

    for (i = 1; i <= 12; ++i) {
        test_random_bytes(digest, sizeof(digest), &state);
        test_random_bytes(key + 1, sizeof(key) - 1, &state);
        CHECK(secp521r1_ec_pubkey_create(&public_key, key));
        CHECK(secp521r1_ecdsa_sign_sha512(&sig, digest, key));
        CHECK(secp521r1_ecdsa_verify_sha512(&sig, digest, &public_key));
        CHECK(secp521r1_ecdsa_signature_serialize_compact(compact, &sig));
        openssl_verify(&public_key, digest, sizeof(digest), EVP_sha512(), compact);
    }
}

static void check_der_limits(const BIGNUM *order) {
    const uint8_t minimal[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    const uint8_t padded_integer[] = {0x30, 7, 2, 2, 0, 1, 2, 1, 1};
    const uint8_t long_short_length[] = {0x30, 0x81, 6, 2, 1, 1, 2, 1, 1};
    uint8_t bytes[SECP521R1_DER_SIGNATURE_MAX_BYTES + 1];
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES] = {0};
    secp521r1_ecdsa_signature signature;
    size_t length, i;

    CHECK(!secp521r1_ecdsa_signature_parse_der(&signature, padded_integer, sizeof(padded_integer)));
    CHECK(!secp521r1_ecdsa_signature_parse_der(&signature, long_short_length, sizeof(long_short_length)));
    CHECK(secp521r1_ecdsa_signature_parse_der(&signature, minimal, sizeof(minimal)));
    CHECK(!secp521r1_ecdsa_signature_serialize_der(NULL, NULL, &signature));
    length = 0;
    CHECK(!secp521r1_ecdsa_signature_serialize_der(NULL, &length, &signature));
    CHECK(length == sizeof(minimal));
    length = sizeof(minimal) - 1;
    bytes[0] = 0x5a;
    CHECK(!secp521r1_ecdsa_signature_serialize_der(bytes, &length, &signature));
    CHECK(length == sizeof(minimal) && bytes[0] == 0x5a);
    length = sizeof(bytes);
    CHECK(secp521r1_ecdsa_signature_serialize_der(bytes, &length, &signature));
    CHECK(length == sizeof(minimal) && memcmp(bytes, minimal, length) == 0);

    CHECK(BN_bn2binpad(order, compact, SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    --compact[SECP521R1_SECKEY_BYTES - 1];
    memcpy(compact + SECP521R1_SECKEY_BYTES, compact, SECP521R1_SECKEY_BYTES);
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact));
    length = sizeof(bytes);
    CHECK(secp521r1_ecdsa_signature_serialize_der(bytes, &length, &signature));
    CHECK(length == SECP521R1_DER_SIGNATURE_MAX_BYTES && bytes[1] == 0x81);
    CHECK(secp521r1_ecdsa_signature_parse_der(&signature, bytes, length));
    CHECK(!secp521r1_ecdsa_signature_parse_der(NULL, bytes, length));
    CHECK(!secp521r1_ecdsa_signature_parse_der(&signature, NULL, length));
    for (i = 0; i < length; ++i) {
        CHECK(!secp521r1_ecdsa_signature_parse_der(&signature, bytes, i));
    }
    CHECK(!secp521r1_ecdsa_signature_parse_der(&signature, bytes, length + 1));
    length = sizeof(bytes);
    CHECK(!secp521r1_ecdsa_signature_serialize_der(bytes, &length, &signature));
    CHECK(length == 0);
}

static void check_recovery_edge_cases(const EC_GROUP *group) {
    uint8_t digest[SECP521R1_SHA512_BYTES] = {0};
    uint8_t key[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES] = {0};
    uint8_t encoded[SECP521R1_UNCOMPRESSED_BYTES];
    const secp521r1_pubkey cleared = {{0}};
    const EC_POINT *generator = EC_GROUP_get0_generator(group);
    EC_POINT *expected = EC_POINT_new(group);
    BIGNUM *x = BN_dup(EC_GROUP_get0_order(group));
    secp521r1_pubkey recovered, parsed;
    secp521r1_ecdsa_signature signature;
    int id;

    CHECK(expected != NULL && x != NULL);
    CHECK(BN_add_word(x, 1));
    /* With r=s=1 and e=0, the recovered Q equals R. Both lifts of
     * x=n+1 exist, enabling deterministic coverage of IDs 2 and 3. */
    compact[SECP521R1_SECKEY_BYTES - 1] = 1;
    compact[sizeof(compact) - 1] = 1;
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact));
    for (id = 2; id <= 3; ++id) {
        CHECK(EC_POINT_set_compressed_coordinates(group, expected, x, id & 1, NULL));
        CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_UNCOMPRESSED,
                                 encoded, sizeof(encoded), NULL) == sizeof(encoded));
        CHECK(secp521r1_ec_pubkey_parse(&parsed, encoded, sizeof(encoded)));
        CHECK(secp521r1_ecdsa_recover_sha512(&recovered, &signature, id, digest));
        CHECK(memcmp(&recovered, &parsed, sizeof(recovered)) == 0);
        CHECK(secp521r1_ecdsa_verify_sha512(&signature, digest, &recovered));
    }
    CHECK(!secp521r1_ecdsa_recover_sha512(&recovered, &signature, -1, digest));
    CHECK(!secp521r1_ecdsa_recover_sha512(&recovered, &signature, 4, digest));
    CHECK(!secp521r1_ecdsa_recover_sha512(&recovered, NULL, 0, digest));
    CHECK(!secp521r1_ecdsa_recover_sha512(&recovered, &signature, 0, NULL));
    CHECK(!secp521r1_ecdsa_recover_sha512(NULL, &signature, 0, digest));
    CHECK(memcmp(&recovered, &cleared, sizeof(cleared)) == 0);

    /* Recovering with a lifted x beyond p must fail. */
    CHECK(BN_copy(x, EC_GROUP_get0_order(group)) != NULL && BN_sub_word(x, 1));
    CHECK(BN_bn2binpad(x, compact, SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact));
    CHECK(!secp521r1_ecdsa_recover_sha512(&recovered, &signature, 2, digest));
    CHECK(memcmp(&recovered, &cleared, sizeof(cleared)) == 0);

    /* With R=G and s=e=1, the recovery equation gives infinity. */
    CHECK(EC_POINT_point2oct(group, generator, POINT_CONVERSION_COMPRESSED,
                             encoded, sizeof(encoded), NULL) == SECP521R1_COMPRESSED_BYTES);
    memcpy(compact, encoded + 1, SECP521R1_SECKEY_BYTES);
    digest[sizeof(digest) - 1] = 1;
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact));
    CHECK(!secp521r1_ecdsa_recover_sha512(&recovered, &signature, encoded[0] & 1, digest));
    CHECK(memcmp(&recovered, &cleared, sizeof(cleared)) == 0);

    /* With r=s=e=1 and Q=-G, verification also reaches infinity. */
    CHECK(secp521r1_ec_pubkey_parse(&parsed, encoded, SECP521R1_COMPRESSED_BYTES));
    CHECK(secp521r1_ec_pubkey_negate(&parsed));
    memset(compact, 0, SECP521R1_SECKEY_BYTES);
    compact[SECP521R1_SECKEY_BYTES - 1] = 1;
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact));
    CHECK(!secp521r1_ecdsa_verify_sha512(&signature, digest, &parsed));

    /* When r=s=p-n and e=0, the verification point is Q itself.
     * Its x=0 must not match the out-of-field candidate r+n=p. */
    BN_zero(x);
    CHECK(EC_POINT_set_compressed_coordinates(group, expected, x, 0, NULL));
    CHECK(EC_POINT_point2oct(group, expected, POINT_CONVERSION_COMPRESSED,
                             encoded, sizeof(encoded), NULL) == SECP521R1_COMPRESSED_BYTES);
    CHECK(secp521r1_ec_pubkey_parse(&parsed, encoded, SECP521R1_COMPRESSED_BYTES));
    CHECK(BN_sub(x, EC_GROUP_get0_field(group), EC_GROUP_get0_order(group)));
    CHECK(BN_bn2binpad(x, compact, SECP521R1_SECKEY_BYTES) == SECP521R1_SECKEY_BYTES);
    memcpy(compact + SECP521R1_SECKEY_BYTES, compact, SECP521R1_SECKEY_BYTES);
    memset(digest, 0, sizeof(digest));
    CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact));
    CHECK(!secp521r1_ecdsa_verify_sha512(&signature, digest, &parsed));

    CHECK(!secp521r1_ecdsa_sign_recoverable_sha512(&signature, NULL, digest, key));
    id = 4;
    CHECK(!secp521r1_ecdsa_sign_recoverable_sha512(&signature, &id, digest, key));
    CHECK(id == 0);
    CHECK(!secp521r1_ecdsa_sign_recoverable_sha512(NULL, &id, digest, key));
    CHECK(!secp521r1_ecdsa_sign_recoverable_sha512(NULL, NULL, digest, key));
    BN_free(x);
    EC_POINT_free(expected);
}

static void check_digest_lengths(const BIGNUM *order) {
    const EVP_MD *hashes[] = {EVP_sha256(), EVP_sha384(), EVP_sha512()};
    uint8_t key[SECP521R1_SECKEY_BYTES] = {0}, digest[96], reduced[65];
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES];
    const uint8_t zero_signature[SECP521R1_COMPACT_SIGNATURE_BYTES] = {0};
    const secp521r1_pubkey zero_key = {{0}};
    secp521r1_pubkey pubkey, recovered;
    secp521r1_ecdsa_signature signature, again;
    BIGNUM *representative = BN_new();
    unsigned i, digest_len;
    int recovery_id, again_id;

    key[sizeof(key) - 1] = 7;
    CHECK(representative != NULL && secp521r1_ec_pubkey_create(&pubkey, key));
    for (i = 0; i < sizeof(hashes) / sizeof(hashes[0]); ++i) {
        CHECK(EVP_Digest("sample", 6, digest, &digest_len, hashes[i], NULL));
        CHECK(secp521r1_ecdsa_sign_digest(&signature, digest, digest_len, key));
        CHECK(secp521r1_ecdsa_verify_digest(&signature, digest, digest_len, &pubkey));
        CHECK(secp521r1_ecdsa_signature_serialize_compact(compact, &signature));
        openssl_verify(&pubkey, digest, digest_len, hashes[i], compact);
        CHECK(secp521r1_ecdsa_sign_recoverable_digest(&again, &recovery_id, digest, digest_len, key));
        CHECK(memcmp(&signature, &again, sizeof(signature)) == 0);
        CHECK(secp521r1_ecdsa_recover_digest(&recovered, &again, recovery_id, digest, digest_len));
        CHECK(memcmp(&recovered, &pubkey, sizeof(pubkey)) == 0);
    }
    /* A 768-bit digest of all ones truncates to 2^521 - 1, above n. */
    memset(digest, 0xff, sizeof(digest));
    CHECK(secp521r1_ecdsa_sign_recoverable_digest(&signature, &recovery_id, digest, sizeof(digest), key));
    CHECK(secp521r1_ecdsa_signature_serialize_compact(compact, &signature));
    openssl_verify(&pubkey, digest, sizeof(digest), NULL, compact);

    /* Neither the trailing seven bits of byte 66 nor later bytes enter
     * the ECDSA scalar or the deterministic nonce. */
    digest[65] ^= 0x7f;
    digest[66] ^= 0xff;
    CHECK(secp521r1_ecdsa_sign_recoverable_digest(&again, &again_id, digest, 66, key));
    CHECK(recovery_id == again_id && memcmp(&signature, &again, sizeof(signature)) == 0);
    CHECK(secp521r1_ecdsa_verify_digest(&signature, digest, 67, &pubkey));
    CHECK(secp521r1_ecdsa_recover_digest(&recovered, &signature, recovery_id, digest, 66));
    CHECK(memcmp(&recovered, &pubkey, sizeof(pubkey)) == 0);
    digest[65] ^= 0x80;
    CHECK(!secp521r1_ecdsa_verify_digest(&signature, digest, sizeof(digest), &pubkey));

    /* An independently reduced 65-byte representative has the same signature. */
    CHECK(BN_set_bit(representative, 521) && BN_sub_word(representative, 1));
    CHECK(BN_sub(representative, representative, order));
    CHECK(BN_bn2binpad(representative, reduced, sizeof(reduced)) == sizeof(reduced));
    CHECK(secp521r1_ecdsa_sign_digest(&again, reduced, sizeof(reduced), key));
    CHECK(memcmp(&signature, &again, sizeof(signature)) == 0);

    CHECK(!secp521r1_ecdsa_sign_recoverable_digest(&again, &recovery_id, digest, 0, key));
    CHECK(recovery_id == 0 && memcmp(again.data, zero_signature, sizeof(zero_signature)) == 0);
    CHECK(!secp521r1_ecdsa_verify_digest(&signature, digest, 0, &pubkey));
    CHECK(!secp521r1_ecdsa_recover_digest(&recovered, &signature, 0, digest, 0));
    CHECK(memcmp(&recovered, &zero_key, sizeof(zero_key)) == 0);
    BN_free(representative);
}

static void check_rfc6979_short_digest_signatures(void) {
    /* RFC 6979 Appendix A.2.7, "sample", with the message hash used as
     * the HMAC hash by the signer. Verification accepts either scheme. */
    const EVP_MD *hashes[] = {EVP_sha256(), EVP_sha384()};
    const char *components[][2] = {
        {
            "1511BB4D675114FE266FC4372B87682BAECC01D3CC62CF2303C92B3526012659"
            "D16876E25C7C1E57648F23B73564D67F61C6F14D527D54972810421E7D87589E1A7",
            "04A171143A83163D6DF460AAF61522695F207A58B95C0644D87E52AA1A347916"
            "E4F7A72930B1BC06DBE22CE3F58264AFD23704CBB63B29B931F7DE6C9D949A7ECFC"
        },
        {
            "1EA842A0E17D2DE4F92C15315C63DDF72685C18195C2BB95E572B9C5136CA4B4"
            "B576AD712A52BE9730627D16054BA40CC0B8D3FF035B12AE75168397F5D50C67451",
            "1F21A3CEE066E1961025FB048BD5FE2B7924D0CD797BABE0A83B66F1E35EEAF5"
            "FDE143FA85DC394A7DEE766523393784484BDF3E00114A1C857CDE1AA203DB65D61"
        }
    };
    uint8_t key[SECP521R1_SECKEY_BYTES], digest[SECP521R1_SHA512_BYTES];
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES];
    secp521r1_pubkey pubkey;
    secp521r1_ecdsa_signature signature;
    unsigned i, digest_len;

    expected_hex(key, sizeof(key), rfc6979_p521_key);
    CHECK(secp521r1_ec_pubkey_create(&pubkey, key));
    for (i = 0; i < sizeof(hashes) / sizeof(hashes[0]); ++i) {
        CHECK(EVP_Digest("sample", 6, digest, &digest_len, hashes[i], NULL));
        expected_hex(compact, SECP521R1_SECKEY_BYTES, components[i][0]);
        expected_hex(compact + SECP521R1_SECKEY_BYTES, SECP521R1_SECKEY_BYTES, components[i][1]);
        CHECK(secp521r1_ecdsa_signature_parse_compact(&signature, compact));
        secp521r1_ecdsa_signature_normalize(&signature, &signature);
        CHECK(secp521r1_ecdsa_verify_digest(&signature, digest, digest_len, &pubkey));
    }
}

int main(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    const BIGNUM *order;

    CHECK(group != NULL);
    order = EC_GROUP_get0_order(group);
    CHECK(order != NULL);
    check_vectors(group);
    check_failures(order);
    check_random();
    check_der_limits(order);
    check_recovery_edge_cases(group);
    check_digest_lengths(order);
    check_rfc6979_short_digest_signatures();
    EC_GROUP_free(group);
    return EXIT_SUCCESS;
}
