#include "field.h"
#include "group.h"
#include "scalar.h"
#include "secp521r1.h"
#include "testutil.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#ifdef SECP521R1_CTIME_NATIVE_BUILD
#include <cpuid.h>
#endif
#ifdef SECP521R1_CTIME_FORCE_NATIVE
int test_native_dispatch_exercised(void);
#endif

static int mark_secret(void *data, size_t length) {
    uint32_t mask;

    VALGRIND_MAKE_MEM_UNDEFINED(data, length);
    if (VALGRIND_GET_VBITS(data, &mask, sizeof(mask)) != 1 || mask != UINT32_MAX) {
        /* Fail if Memcheck is absent or the operand was not marked secret. */
        fputs("Memcheck did not mark the arithmetic input secret\n", stderr);
        return 0;
    }
    return 1;
}

static int check_field(fe a, fe b) {
    fe result;
    uint32_t select;

    if (!mark_secret(&a, sizeof(a)) || !mark_secret(&b, sizeof(b))) {
        return 0;
    }

    fe_add(&result, &a, &b);
    fe_sub(&result, &result, &a);
    fe_mul(&result, &result, &b);
    fe_square(&result, &result);
    fe_mul3_sum_diff(&result, &result, &a);
    fe_square_sum_sub_sum(&result, &result, &b, &a, &b);
    fe_square_sub_scaled(&result, &result, &b, 3);
    fe_jacobian_double_y(&result, &result, &b, &a, &a);
    fe_negate(&result, &result);
    fe_inverse(&result, &result);
    select = fe_sqrt(&result, &result);
    select ^= fe_is_zero(&a);
    select ^= fe_equal(&a, &b);
    fe_select(&result, &result, &a, select);
    return 1;
}

static int check_scalar(const uint8_t *x, const uint8_t *y) {
    uint8_t bytes[SCALAR_BYTES], other[SCALAR_BYTES];
    scalar a, b, result;
    uint32_t select;

    memcpy(bytes, x, sizeof(bytes));
    memcpy(other, y, sizeof(other));
    if (!mark_secret(bytes, sizeof(bytes)) || !mark_secret(other, sizeof(other))) {
        return 0;
    }
    select = scalar_decode(&a, bytes);
    scalar_decode_reduce(&b, other);
    scalar_add(&result, &a, &b);
    scalar_sub(&result, &result, &a);
    scalar_mul(&result, &result, &b);
    scalar_negate(&result, &result);
    scalar_inverse(&result, &result);
    select ^= scalar_is_zero(&result);
    select ^= scalar_is_high(&a);
    select ^= scalar_equal(&a, &b);
    scalar_select(&result, &result, &a, select);
    scalar_encode(bytes, &result);
    return 1;
}

/* Compare the synthetic test result only after both secret operations
 * finish. Revealing this bit in the harness keeps the multiplication
 * observable even under whole-program optimization. */
static int check_equivalent(const point *a, const point *b) {
    fe ax, ay, bx, by;
    uint32_t af = point_to_affine(&ax, &ay, a);
    uint32_t bf = point_to_affine(&bx, &by, b);
    uint32_t equal = (uint32_t)(af == bf) & fe_equal(&ax, &bx) & fe_equal(&ay, &by);

    VALGRIND_MAKE_MEM_DEFINED(&equal, sizeof(equal));
    return equal == 1;
}

static int check_group(uint8_t top_bit) {
    uint8_t bytes[SCALAR_BYTES] = {0};
    point base = point_generator, expected, result;
    scalar key;
    fe x, y;
    uint32_t finite;

    bytes[0] = top_bit;
    if (!mark_secret(bytes, sizeof(bytes)) || !mark_secret(&base, sizeof(base))) {
        return 0;
    }
    (void)scalar_decode(&key, bytes);
    point_mul_generator(&expected, &key);
    finite = point_to_affine(&x, &y, &expected);
    fe_select(&x, &x, &y, finite);
    point_mul(&result, &base, &key);
    if (!check_equivalent(&result, &expected)) {
        return 0;
    }
    point_negate(&base, &base);
    point_add(&result, &result, &base);
    point_double(&result, &result);
    finite = point_to_affine(&x, &y, &result);
    fe_select(&x, &x, &y, finite);
    return 1;
}

static int check_secret_window_boundary(uint8_t key_byte) {
    uint8_t encoded[SCALAR_BYTES] = {0};
    uint8_t blind[SCALAR_BLIND_BYTES] = {[SCALAR_BLIND_BYTES - 1] = 1};
    fe scale = {{17}};
    scalar k;
    point expected, result;

    encoded[SCALAR_BYTES - 1] = key_byte;
    if (!scalar_decode(&k, encoded)) {
        return 0;
    }
    point_mul_generator(&expected, &k);
    if (!mark_secret(&k, sizeof(k)) || !mark_secret(blind, sizeof(blind)) ||
        !mark_secret(&scale, sizeof(scale))) {
        return 0;
    }
    point_mul_blinded(&result, &point_generator, &k, &scale, blind);
    return check_equivalent(&result, &expected);
}

static int test_nonce(uint8_t nonce[SCALAR_BYTES], const uint8_t message[SCALAR_BYTES],
                       const uint8_t key[SCALAR_BYTES], unsigned int attempt, void *data) {
    (void)message;
    memcpy(nonce, attempt == 0 ? data : key, SCALAR_BYTES);
    return 1;
}

static int check_api(uint8_t key_byte) {
    uint8_t key[SECP521R1_SECKEY_BYTES] = {0}, tweak[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t secret[SECP521R1_ECDH_BYTES];
    uint8_t digest[SECP521R1_SHA512_BYTES] = {3};
    uint8_t wide_digest[SECP521R1_SECKEY_BYTES];
    uint8_t invalid_nonce[SCALAR_BYTES] = {0};
    secp521r1_pubkey peer, generated;
    secp521r1_keypair keypair;
    secp521r1_ecdsa_signature signature;
    int recovery_id;

    tweak[sizeof(tweak) - 1] = 5;
    if (!secp521r1_ec_pubkey_create(&peer, tweak)) {
        return 0;
    }
    key[sizeof(key) - 1] = key_byte;
    memset(wide_digest, 0xff, sizeof(wide_digest));
    if (!mark_secret(key, sizeof(key)) || !mark_secret(tweak, sizeof(tweak)) ||
        !mark_secret(invalid_nonce, sizeof(invalid_nonce))) {
        return 0;
    }
    (void)secp521r1_ec_seckey_verify(key);
    (void)secp521r1_ec_pubkey_create(&generated, key);
    (void)secp521r1_ecdh_raw(secret, &peer, key);
    (void)secp521r1_ecdh_derive(secret, sizeof(secret), &peer, key, test_ecdh_fold, NULL);
    (void)secp521r1_ecdsa_sign_sha512(&signature, digest, key);
    (void)secp521r1_ecdsa_sign_digest(&signature, wide_digest, sizeof(wide_digest), key);
    (void)secp521r1_ecdsa_sign_recoverable_sha512(&signature, &recovery_id, digest, key);
    (void)secp521r1_ecdsa_sign_digest_with_nonce(NULL, &signature, &recovery_id,
                                                 wide_digest, sizeof(wide_digest), key, test_nonce, invalid_nonce);
    (void)secp521r1_keypair_create(&keypair, key);
    (void)secp521r1_keypair_xonly_tweak_add(&keypair, tweak);
    (void)secp521r1_keypair_sec(secret, &keypair);
    secp521r1_keypair_clear(&keypair);
    (void)secp521r1_ec_seckey_negate(key);
    (void)secp521r1_ec_seckey_tweak_add(key, tweak);
    (void)secp521r1_ec_seckey_tweak_mul(key, tweak);
    return 1;
}

static int check_context(void) {
    const size_t size = secp521r1_context_preallocated_size();
    uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES] = {1};
    uint8_t key[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t test_key[SECP521R1_SECKEY_BYTES] = {0};
    uint8_t secret[SECP521R1_ECDH_BYTES], digest[SECP521R1_SHA512_BYTES] = {3};
    secp521r1_pubkey peer, generated;
    secp521r1_keypair keypair;
    secp521r1_ecdsa_signature signature;
    int recovery_id, ok;
    void *storage = malloc(size);
    void *copy = malloc(size);
    secp521r1_context *context = secp521r1_context_preallocated_create(storage, size);
    secp521r1_context *cloned = NULL;

    key[sizeof(key) - 1] = 3;
    test_key[sizeof(test_key) - 1] = 7;
    ok = context != NULL && secp521r1_ec_pubkey_create(&peer, test_key) &&
        mark_secret(seed, sizeof(seed)) && mark_secret(key, sizeof(key)) &&
        mark_secret(test_key, sizeof(test_key)) &&
        secp521r1_context_randomize(context, seed);
    if (ok) {
        cloned = secp521r1_context_preallocated_clone(context, copy, size);
        ok = cloned != NULL;
    }
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    if (ok) {
        (void)secp521r1_ec_pubkey_create_with_context(cloned, &generated, key);
        (void)secp521r1_ecdh_raw_with_context(cloned, secret, &peer, key);
        (void)secp521r1_ecdh_derive_with_context(cloned, secret, sizeof(secret), &peer, key,
                                                 test_ecdh_fold, NULL);
        (void)secp521r1_ecdsa_sign_sha512_with_context(cloned, &signature, digest, key);
        (void)secp521r1_ecdsa_sign_recoverable_sha512_with_context(cloned, &signature, &recovery_id, digest, key);
        (void)secp521r1_keypair_create_with_context(cloned, &keypair, key);
        (void)secp521r1_keypair_xonly_tweak_add_with_context(cloned, &keypair, test_key);
        secp521r1_keypair_clear(&keypair);
    }
    secp521r1_context_preallocated_destroy(cloned);
    free(copy);
    return ok;
}

int main(void) {
    const fe values[] = {
        {{0}},
        {{1}},
        FE_CONST(UINT64_MAX - 1u, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX,
                 UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_C(511))
    };
    uint8_t scalars[4][SCALAR_BYTES] = {{0}};
    unsigned i, j;
    int ok;

#ifdef SECP521R1_CTIME_FORCE_NATIVE
    if (!RUNNING_ON_VALGRIND) {
        fputs("This test requires the native Memcheck launcher\n", stderr);
        return EXIT_FAILURE;
    }
    puts("Memcheck test-only point dispatch: forced BMI2/ADX");
#endif
#ifdef SECP521R1_CTIME_NATIVE_BUILD
    /* Valgrind may hide CPU features; record which point dispatch path
     * these annotation checks can actually reach. */
    {
        unsigned eax, ebx, ecx, edx;
        const int available = __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx);
        printf("Memcheck CPU dispatch: BMI2=%d ADX=%d\n",
               available && (ebx & bit_BMI2) != 0, available && (ebx & bit_ADX) != 0);
    }
#endif
    for (i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        for (j = 0; j < sizeof(values) / sizeof(values[0]); ++j) {
            if (!check_field(values[i], values[j])) {
                return EXIT_FAILURE;
            }
        }
    }
    scalars[1][SCALAR_BYTES - 1] = 1;
    scalars[2][0] = 1;
    memset(scalars[3], 0xff, sizeof(scalars[3]));
    for (i = 0; i < sizeof(scalars) / sizeof(scalars[0]); ++i) {
        for (j = 0; j < sizeof(scalars) / sizeof(scalars[0]); ++j) {
            if (!check_scalar(scalars[i], scalars[j])) {
                return EXIT_FAILURE;
            }
        }
    }
    ok = check_group(0) && check_group(1)
        && check_secret_window_boundary(45) && check_secret_window_boundary(46)
        && check_api(0) && check_api(3) && check_context();
#ifdef SECP521R1_CTIME_FORCE_NATIVE
    ok = ok && test_native_dispatch_exercised();
#endif
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
