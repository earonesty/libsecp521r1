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
    return buffer;
}

static void release_words(guarded_words buffer) {
    CHECK(munmap(buffer.mapping, buffer.mapping_size) == 0);
}

static void encode(const BIGNUM *number, uint64_t words[WORDS]) {
    CHECK(BN_bn2lebinpad(number, (uint8_t *)words, WORDS * (int)sizeof(uint64_t)) ==
          WORDS * (int)sizeof(uint64_t));
}

static void check_inverse(int upper) {
    guarded_words input = allocate_words(WORDS, upper);
    guarded_words output = allocate_words(WORDS, upper);
    uint64_t expected[WORDS] = {0};
    /* 2 * 2^520 = 1 modulo 2^521 - 1. */
    input.words[0] = 2;
    expected[8] = UINT64_C(1) << 8;
    secp521r1_x86_inverse(output.words, input.words);
    CHECK(memcmp(output.words, expected, sizeof(expected)) == 0);
    secp521r1_x86_inverse(input.words, input.words);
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

static void check_points(int upper) {
    guarded_words input = allocate_words(JACOBIAN_WORDS, upper);
    guarded_words output = allocate_words(JACOBIAN_WORDS, upper);
    guarded_words affine = allocate_words(AFFINE_WORDS, upper);
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    const EC_POINT *generator;
    EC_POINT *twice, *thrice;
    uint64_t initial[JACOBIAN_WORDS] = {0};

    CHECK(group != NULL && ctx != NULL);
    generator = EC_GROUP_get0_generator(group);
    twice = EC_POINT_new(group);
    thrice = EC_POINT_new(group);
    CHECK(generator != NULL && twice != NULL && thrice != NULL);
    CHECK(EC_POINT_dbl(group, twice, generator, ctx));
    CHECK(EC_POINT_add(group, thrice, twice, generator, ctx));
    point_words(group, generator, initial, ctx);
    initial[AFFINE_WORDS] = 1;
    point_words(group, twice, affine.words, ctx);

    memcpy(input.words, initial, sizeof(initial));
    secp521r1_x86_jdouble(output.words, input.words);
    check_point(group, twice, output.words, ctx);
    secp521r1_x86_jdouble(input.words, input.words);
    check_point(group, twice, input.words, ctx);

    memcpy(input.words, initial, sizeof(initial));
    secp521r1_x86_jmixadd(output.words, input.words, affine.words);
    check_point(group, thrice, output.words, ctx);
    secp521r1_x86_jmixadd(input.words, input.words, affine.words);
    check_point(group, thrice, input.words, ctx);

    EC_POINT_free(thrice);
    EC_POINT_free(twice);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
    release_words(affine);
    release_words(output);
    release_words(input);
}

int main(void) {
    unsigned eax, ebx, ecx, edx;
    const unsigned required = bit_BMI2 | bit_ADX;
    const int native = __get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) &&
        (ebx & required) == required;

    for (int upper = 0; upper <= 1; ++upper) {
        check_inverse(upper);
        if (native) {
            check_points(upper);
        }
    }
    if (!native) {
        puts("BMI2/ADX unavailable: tested assembly inversion only");
    }
    return EXIT_SUCCESS;
}
