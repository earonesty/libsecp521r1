#define _GNU_SOURCE
#include <cpuid.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "field.h"
#ifdef SECP521R1_CTIME_NATIVE_GUARDS
#include <valgrind/memcheck.h>
#endif

enum { WORDS = 9, JACOBIAN_WORDS = 27, AFFINE_WORDS = 18 };

void secp521r1_x86_inverse(uint64_t out[WORDS], const uint64_t in[WORDS]);
void secp521r1_x86_jdouble(uint64_t out[JACOBIAN_WORDS], const uint64_t in[JACOBIAN_WORDS]);
void secp521r1_x86_jmixadd(uint64_t out[JACOBIAN_WORDS], const uint64_t in[JACOBIAN_WORDS],
                           const uint64_t affine[AFFINE_WORDS]);

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static const uint64_t *expected_inverse_operand;
static unsigned inverse_calls;

void __real_secp521r1_x86_inverse(uint64_t out[WORDS], const uint64_t in[WORDS]);

void __wrap_secp521r1_x86_inverse(uint64_t out[WORDS], const uint64_t in[WORDS]) {
    if (expected_inverse_operand != NULL) {
        CHECK(out == in);
        CHECK(memcmp(in, expected_inverse_operand, WORDS * sizeof(uint64_t)) == 0);
        ++inverse_calls;
    }
    __real_secp521r1_x86_inverse(out, in);
}

#ifdef SECP521R1_CTIME_NATIVE_GUARDS
static int taint_operands;

static void mark_secret(uint64_t *words, size_t size) {
    uint8_t bits[JACOBIAN_WORDS * sizeof(uint64_t)];

    if (taint_operands) {
        CHECK(size <= sizeof(bits));
        VALGRIND_MAKE_MEM_UNDEFINED(words, size);
        CHECK(VALGRIND_GET_VBITS(words, bits, size) == 1);
        for (size_t i = 0; i < size; ++i) {
            CHECK(bits[i] == UINT8_MAX);
        }
    }
}

static void reveal_result(uint64_t *words, size_t size) {
    if (taint_operands) {
        VALGRIND_MAKE_MEM_DEFINED(words, size);
    }
}
#else
static void mark_secret(uint64_t *words, size_t size) {
    (void)words;
    (void)size;
}

static void reveal_result(uint64_t *words, size_t size) {
    (void)words;
    (void)size;
}
#endif

typedef struct {
    uint8_t *mapping;
    size_t mapping_size;
    uint64_t *words;
} guarded_words;

/* Make either edge of the exact operand allocation abut a guard page.
 * Test both edges so a native load/store crossing either boundary faults,
 * including in assembly that ASan cannot instrument. */
static guarded_words allocate_words(size_t words, int upper) {
    guarded_words buffer;
    long page = sysconf(_SC_PAGESIZE);
    size_t page_size;

    CHECK(page > 0);
    page_size = (size_t)page;
    CHECK(words * sizeof(uint64_t) <= page_size);
    buffer.mapping_size = 3 * page_size;
    buffer.mapping = mmap(NULL, buffer.mapping_size, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(buffer.mapping != MAP_FAILED);
    CHECK(mprotect(buffer.mapping + page_size, page_size, PROT_READ | PROT_WRITE) == 0);
    buffer.words = (uint64_t *)(buffer.mapping + page_size +
        (upper ? page_size - words * sizeof(uint64_t) : 0));
#ifdef SECP521R1_CTIME_NATIVE_GUARDS
    if (taint_operands) {
        /* In Memcheck, make even the accessible portion of the mapping
         * outside the exact operand range inaccessible. */
        VALGRIND_MAKE_MEM_NOACCESS(buffer.mapping, buffer.mapping_size);
        VALGRIND_MAKE_MEM_DEFINED(buffer.words, words * sizeof(uint64_t));
    }
#endif
    return buffer;
}

static void release_words(guarded_words buffer) {
    CHECK(munmap(buffer.mapping, buffer.mapping_size) == 0);
}

static void encode(const BIGNUM *number, uint64_t words[WORDS]) {
    CHECK(BN_bn2lebinpad(number, (uint8_t *)words, WORDS * (int)sizeof(uint64_t)) ==
          WORDS * (int)sizeof(uint64_t));
}

static void check_inverse_wrapper(const BIGNUM *value, const BIGNUM *prime, BN_CTX *ctx) {
    const int zero = BN_is_zero(value);
    BIGNUM *expected = BN_new();
    uint64_t operand[WORDS];
    uint8_t bytes[FE_BYTES], result[FE_BYTES];
    fe input, output;

    CHECK(expected != NULL);
    CHECK(BN_bn2binpad(value, bytes, (int)sizeof(bytes)) == (int)sizeof(bytes));
    CHECK(fe_decode(&input, bytes));
    if (zero) {
        memset(operand, 0, sizeof(operand));
        operand[0] = 1;
        BN_zero(expected);
    } else {
        encode(value, operand);
        CHECK(BN_mod_inverse(expected, value, prime, ctx) == expected);
    }
    CHECK(BN_bn2binpad(expected, bytes, (int)sizeof(bytes)) == (int)sizeof(bytes));

    inverse_calls = 0;
    expected_inverse_operand = operand;
    fe_inverse(&output, &input);
    fe_inverse(&input, &input);
    expected_inverse_operand = NULL;
    CHECK(inverse_calls == 2);
    fe_encode(result, &output);
    CHECK(memcmp(result, bytes, sizeof(result)) == 0);
    fe_encode(result, &input);
    CHECK(memcmp(result, bytes, sizeof(result)) == 0);
    BN_free(expected);
}

static void check_inverse_wrapper_boundaries(void) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *value = BN_new();
    const BIGNUM *prime;

    CHECK(group != NULL && ctx != NULL && value != NULL);
    prime = EC_GROUP_get0_field(group);
    CHECK(prime != NULL);
    BN_zero(value);
    check_inverse_wrapper(value, prime, ctx);
    CHECK(BN_set_word(value, 2));
    check_inverse_wrapper(value, prime, ctx);
    CHECK(BN_copy(value, prime) == value && BN_sub_word(value, 1));
    check_inverse_wrapper(value, prime, ctx);
    BN_free(value);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
}

static void check_inverse(int upper) {
    guarded_words input = allocate_words(WORDS, upper);
    guarded_words output = allocate_words(WORDS, upper);
    uint64_t expected[WORDS] = {0};
    /* 2 * 2^520 = 1 modulo 2^521 - 1. */
    input.words[0] = 2;
    expected[8] = UINT64_C(1) << 8;
    mark_secret(input.words, sizeof(expected));
    secp521r1_x86_inverse(output.words, input.words);
    reveal_result(output.words, sizeof(expected));
    CHECK(memcmp(output.words, expected, sizeof(expected)) == 0);
    mark_secret(input.words, sizeof(expected));
    secp521r1_x86_inverse(input.words, input.words);
    reveal_result(input.words, sizeof(expected));
    CHECK(memcmp(input.words, expected, sizeof(expected)) == 0);
    release_words(output);
    release_words(input);
}

static void point_words(const EC_GROUP *group, const EC_POINT *point,
                        uint64_t words[AFFINE_WORDS], BN_CTX *ctx) {
    BIGNUM *x = BN_new(), *y = BN_new();

    CHECK(x != NULL && y != NULL);
    CHECK(EC_POINT_get_affine_coordinates(group, point, x, y, ctx));
    encode(x, words);
    encode(y, words + WORDS);
    BN_free(y);
    BN_free(x);
}

static void check_point(const EC_GROUP *group, const EC_POINT *expected,
                        const uint64_t words[JACOBIAN_WORDS], BN_CTX *ctx) {
    const int length = WORDS * (int)sizeof(uint64_t);
    BIGNUM *x = BN_lebin2bn((const uint8_t *)words, length, NULL);
    BIGNUM *y = BN_lebin2bn((const uint8_t *)(words + WORDS), length, NULL);
    BIGNUM *z = BN_lebin2bn((const uint8_t *)(words + AFFINE_WORDS), length, NULL);
    const BIGNUM *prime = EC_GROUP_get0_field(group);
    EC_POINT *point = EC_POINT_new(group);
    BIGNUM *inverse;

    CHECK(x != NULL && y != NULL && z != NULL && point != NULL);
    CHECK(BN_cmp(x, prime) < 0 && BN_cmp(y, prime) < 0 && BN_cmp(z, prime) < 0);
    inverse = BN_mod_inverse(NULL, z, prime, ctx);
    CHECK(inverse != NULL);
    CHECK(BN_mod_mul(x, x, inverse, prime, ctx));
    CHECK(BN_mod_mul(x, x, inverse, prime, ctx));
    for (int i = 0; i < 3; ++i) {
        CHECK(BN_mod_mul(y, y, inverse, prime, ctx));
    }
    CHECK(EC_POINT_set_affine_coordinates(group, point, x, y, ctx));
    CHECK(EC_POINT_cmp(group, point, expected, ctx) == 0);
    BN_free(inverse);
    EC_POINT_free(point);
    BN_free(z);
    BN_free(y);
    BN_free(x);
}

static void check_points(int upper, unsigned scale) {
    guarded_words input = allocate_words(JACOBIAN_WORDS, upper);
    guarded_words output = allocate_words(JACOBIAN_WORDS, upper);
    guarded_words affine = allocate_words(AFFINE_WORDS, upper);
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    const EC_POINT *generator;
    EC_POINT *twice, *thrice;
    uint64_t initial[JACOBIAN_WORDS] = {0};
    BIGNUM *x = BN_new(), *y = BN_new(), *z = BN_new();
    const BIGNUM *prime;

    CHECK(x != NULL && y != NULL && z != NULL);

    CHECK(group != NULL && ctx != NULL);
    generator = EC_GROUP_get0_generator(group);
    twice = EC_POINT_new(group);
    thrice = EC_POINT_new(group);
    CHECK(generator != NULL && twice != NULL && thrice != NULL);
    CHECK(EC_POINT_dbl(group, twice, generator, ctx));
    CHECK(EC_POINT_add(group, thrice, twice, generator, ctx));
    /* Exercise both affine and non-unit projective coordinates. */
    prime = EC_GROUP_get0_field(group);
    CHECK(EC_POINT_get_affine_coordinates(group, generator, x, y, ctx));
    CHECK(BN_set_word(z, scale));
    for (unsigned i = 0; i < 2; ++i) {
        CHECK(BN_mod_mul(x, x, z, prime, ctx));
        CHECK(BN_mod_mul(y, y, z, prime, ctx));
    }
    CHECK(BN_mod_mul(y, y, z, prime, ctx));
    encode(x, initial);
    encode(y, initial + WORDS);
    encode(z, initial + AFFINE_WORDS);
    point_words(group, twice, affine.words, ctx);

    memcpy(input.words, initial, sizeof(initial));
    mark_secret(input.words, sizeof(initial));
    secp521r1_x86_jdouble(output.words, input.words);
    reveal_result(output.words, sizeof(initial));
    check_point(group, twice, output.words, ctx);
    mark_secret(input.words, sizeof(initial));
    secp521r1_x86_jdouble(input.words, input.words);
    reveal_result(input.words, sizeof(initial));
    check_point(group, twice, input.words, ctx);

    memcpy(input.words, initial, sizeof(initial));
    mark_secret(input.words, sizeof(initial));
    mark_secret(affine.words, AFFINE_WORDS * sizeof(uint64_t));
    secp521r1_x86_jmixadd(output.words, input.words, affine.words);
    reveal_result(output.words, sizeof(initial));
    check_point(group, thrice, output.words, ctx);
    mark_secret(input.words, sizeof(initial));
    mark_secret(affine.words, AFFINE_WORDS * sizeof(uint64_t));
    secp521r1_x86_jmixadd(input.words, input.words, affine.words);
    reveal_result(input.words, sizeof(initial));
    check_point(group, thrice, input.words, ctx);

    BN_free(z);
    BN_free(y);
    BN_free(x);
    EC_POINT_free(thrice);
    EC_POINT_free(twice);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
    release_words(affine);
    release_words(output);
    release_words(input);
}

int main(int argc, char **argv) {
    unsigned eax, ebx, ecx, edx;
    const unsigned required = bit_BMI2 | bit_ADX;
    int native = __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) &&
        (ebx & required) == required;

    /* The test launcher checks the real CPU outside Valgrind before
     * requesting this mode. Valgrind may hide ADX despite emulating the
     * instructions; a missing emulator implementation fails the test. */
    if (argc == 2 && strcmp(argv[1], "--native-available") == 0) {
        return native ? EXIT_SUCCESS : 77;
    }
#ifdef SECP521R1_CTIME_NATIVE_GUARDS
    if (argc == 2 && strcmp(argv[1], "--secret-native") == 0) {
        CHECK(RUNNING_ON_VALGRIND);
        taint_operands = 1;
        native = 1;
        puts("Memcheck native guard-page operands: inversion, doubling, mixed addition");
    } else
#endif
    {
        CHECK(argc == 1);
    }
    check_inverse_wrapper_boundaries();
    for (int upper = 0; upper <= 1; ++upper) {
        check_inverse(upper);
        if (native) {
            check_points(upper, 1);
            check_points(upper, 7);
        }
    }
    if (!native) {
        puts("BMI2/ADX unavailable: tested assembly inversion only");
    }
    return EXIT_SUCCESS;
}
