#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "secp521r1.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef SECP521R1_X86_64_ASM
#include <cpuid.h>
#endif

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

enum { WARMUP = 64, MIN_SAMPLES = 64 };

typedef struct {
    uint64_t ticks;
    unsigned category;
} sample;

typedef struct {
    const secp521r1_context *context;
    secp521r1_pubkey peer;
    uint8_t secret[SECP521R1_SECKEY_BYTES];
    uint8_t nonce[SECP521R1_SECKEY_BYTES];
    uint8_t digest[SECP521R1_SHA512_BYTES];
    uint8_t tweak[SECP521R1_SECKEY_BYTES];
    union {
        secp521r1_pubkey pubkey;
        secp521r1_ecdsa_signature signature;
        uint8_t shared[2 * SECP521R1_ECDH_BYTES];
        secp521r1_keypair keypair;
    } output;
} fixture;

typedef int (*timed_op)(fixture *, unsigned);

typedef struct {
    const char *name;
    timed_op operation;
    size_t output_size;
} operation;

static volatile uint64_t sink;

static void fail(const char *message) {
    fprintf(stderr, "%s\n", message);
    exit(EXIT_FAILURE);
}

#ifdef _WIN32
static uint64_t ticks_per_second(void) {
    LARGE_INTEGER value;

    if (!QueryPerformanceFrequency(&value) || value.QuadPart <= 0) {
        fail("Performance counter frequency unavailable");
    }
    return (uint64_t)value.QuadPart;
}

static uint64_t ticks_now(void) {
    LARGE_INTEGER value;

    if (!QueryPerformanceCounter(&value) || value.QuadPart < 0) {
        fail("Performance counter unavailable");
    }
    return (uint64_t)value.QuadPart;
}

static const char *clock_name = "QueryPerformanceCounter";
#else
#ifdef CLOCK_MONOTONIC_RAW
#define TIMING_CLOCK CLOCK_MONOTONIC_RAW
static const char *clock_name = "CLOCK_MONOTONIC_RAW";
#else
#define TIMING_CLOCK CLOCK_MONOTONIC
static const char *clock_name = "CLOCK_MONOTONIC";
#endif

static uint64_t ticks_per_second(void) {
    return UINT64_C(1000000000);
}

static uint64_t ticks_now(void) {
    struct timespec value;

    if (clock_gettime(TIMING_CLOCK, &value) != 0) {
        fail("Monotonic clock unavailable");
    }
    return (uint64_t)value.tv_sec * ticks_per_second() + (uint64_t)value.tv_nsec;
}
#endif

static uint64_t test_random(uint64_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

static int keygen(fixture *f, unsigned category) {
    (void)category;
    return secp521r1_ec_pubkey_create_with_context(f->context, &f->output.pubkey, f->secret);
}

static int sign(fixture *f, unsigned category) {
    (void)category;
    return secp521r1_ecdsa_sign_sha512_with_context(f->context, &f->output.signature, f->digest, f->secret);
}

static int copy_nonce(uint8_t nonce[SECP521R1_SECKEY_BYTES], const uint8_t *message,
                      const uint8_t *key, unsigned int attempt, void *data) {
    (void)message;
    (void)key;
    memcpy(nonce, data, SECP521R1_SECKEY_BYTES);
    return attempt == 0;
}

static int sign_nonce(fixture *f, unsigned category) {
    (void)category;
    return secp521r1_ecdsa_sign_digest_with_nonce(f->context, &f->output.signature, NULL,
                                                  f->digest, sizeof(f->digest), f->secret, copy_nonce, f->nonce);
}

static int ecdh(fixture *f, unsigned category) {
    (void)category;
    return secp521r1_ecdh_raw_with_context(f->context, f->output.shared, &f->peer, f->secret);
}

static int capture_point(uint8_t *out, size_t out_len, const uint8_t *x,
                         const uint8_t *y, void *data) {
    (void)out_len;
    (void)data;
    memcpy(out, x, SECP521R1_ECDH_BYTES);
    memcpy(out + SECP521R1_ECDH_BYTES, y, SECP521R1_ECDH_BYTES);
    return 1;
}

static int ecdh_derive(fixture *f, unsigned category) {
    (void)category;
    return secp521r1_ecdh_derive_with_context(f->context, f->output.shared, sizeof(f->output.shared),
                                             &f->peer, f->secret, capture_point, NULL);
}

static int keypair_tweak(fixture *f, unsigned category) {
    (void)category;
    return secp521r1_keypair_xonly_tweak_add_with_context(f->context, &f->output.keypair, f->tweak);
}

static int calibration(fixture *f, unsigned category) {
    unsigned i;

    (void)f;
    for (i = 0; i < 64u + 512u * category; ++i) {
        sink += i;
    }
    return 1;
}

static const operation operations[] = {
    {"keygen", keygen, sizeof(secp521r1_pubkey)},
    {"sign", sign, sizeof(secp521r1_ecdsa_signature)},
    {"sign-nonce", sign_nonce, sizeof(secp521r1_ecdsa_signature)},
    {"ecdh", ecdh, SECP521R1_ECDH_BYTES},
    {"ecdh-derive", ecdh_derive, 2 * SECP521R1_ECDH_BYTES},
    {"keypair-tweak", keypair_tweak, sizeof(secp521r1_keypair)},
    {"calibration", calibration, 0}
};

static void prepare_scalar(uint8_t bytes[SECP521R1_SECKEY_BYTES], uint64_t *random,
                            unsigned category, uint8_t fixed) {
    size_t i;

    if (category == 0) {
        memset(bytes, 0, SECP521R1_SECKEY_BYTES);
        bytes[SECP521R1_SECKEY_BYTES - 1] = fixed;
    } else {
        do {
            for (i = 0; i < SECP521R1_SECKEY_BYTES; ++i) {
                bytes[i] = (uint8_t)test_random(random);
            }
            bytes[0] &= 1u;
        } while (!secp521r1_ec_seckey_verify(bytes));
    }
}

static uint64_t measure(fixture *f, const operation *op, unsigned category, uint64_t *random) {
    const uint8_t *output = (const uint8_t *)&f->output;
    uint64_t start, end, checksum = 0;
    size_t i;
    int result;

    prepare_scalar(f->secret, random, category, 1);
    if (op->operation == sign_nonce) {
        prepare_scalar(f->nonce, random, category, 2);
    }
    if (op->operation == keypair_tweak &&
        !secp521r1_keypair_create_with_context(f->context, &f->output.keypair, f->secret)) {
        fail("Timing keypair setup failed");
    }
    start = ticks_now();
    result = op->operation(f, category);
    end = ticks_now();
    if (!result || end < start) {
        fail("Timed operation failed or the clock moved backwards");
    }
    for (i = 0; i < op->output_size; ++i) {
        checksum += output[i];
    }
    if (op->output_size != 0) {
        sink ^= checksum;
    }
    return end - start;
}

/* Report point dispatch on the pinned CPU outside the measurement loop.
 * Both paths in an assembly build use native field inversion. */
static const char *timing_backend(void) {
#ifdef SECP521R1_X86_64_ASM
    unsigned eax, ebx, ecx, edx;
    const unsigned required = bit_BMI2 | bit_ADX;
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) && (ebx & required) == required) {
        return "wide-asm-native";
    }
    return "wide-asm-fallback";
#else
    return SECP521R1_TIMING_BACKEND;
#endif
}

static uint64_t number(const char *arg) {
    char *end;
    uintmax_t value;

    errno = 0;
    value = strtoumax(arg, &end, 10);
    if (arg[0] < '0' || arg[0] > '9' || *end != '\0' || errno != 0 || value > UINT64_MAX) {
        fail("Expected an unsigned decimal integer");
    }
    return (uint64_t)value;
}

int main(int argc, char **argv) {
    const operation *op = NULL;
    const uint8_t seed_bytes[SECP521R1_CONTEXT_SEED_BYTES] = {7};
    const uint8_t peer_secret[SECP521R1_SECKEY_BYTES] = {[SECP521R1_SECKEY_BYTES - 1] = 29};
    fixture f = {0};
    secp521r1_context *context = NULL;
    void *storage = NULL;
    sample *samples;
    uint64_t count, seed, shuffle, random;
    size_t i;

    if (argc == 2 && strcmp(argv[1], "--backend") == 0) {
        puts(timing_backend());
        return 0;
    }
    if (argc != 5) {
        fail("Usage: timing_samples [keygen|sign|sign-nonce|ecdh|ecdh-derive|keypair-tweak|calibration]"
             " [blinded|unblinded] samples seed");
    }
    for (i = 0; i < sizeof(operations) / sizeof(operations[0]); ++i) {
        if (strcmp(operations[i].name, argv[1]) == 0) {
            op = &operations[i];
            break;
        }
    }
    if (op == NULL) {
        fail("Unknown timing operation");
    }
    count = number(argv[3]);
    seed = number(argv[4]);
    if (count < MIN_SAMPLES || count > SIZE_MAX / sizeof(*samples) || seed == 0 || seed > UINT32_MAX) {
        fail("At least 64 samples and a nonzero 32-bit seed are required");
    }
    if (strcmp(argv[2], "blinded") == 0) {
        const size_t size = secp521r1_context_preallocated_size();

        storage = malloc(size);
        context = secp521r1_context_preallocated_create(storage, size);
        if (context == NULL || !secp521r1_context_randomize(context, seed_bytes)) {
            fail("Timing context setup failed");
        }
    } else if (strcmp(argv[2], "unblinded") != 0) {
        fail("Unknown timing context mode");
    }
    f.context = context;
    f.digest[0] = 5;
    f.tweak[sizeof(f.tweak) - 1] = 19;
    if (!secp521r1_ec_pubkey_create(&f.peer, peer_secret)) {
        fail("Timing peer setup failed");
    }
    samples = malloc((size_t)count * sizeof(*samples));
    if (samples == NULL) {
        fail("Timing sample allocation failed");
    }
    shuffle = seed ^ UINT64_C(0x69ce7a1c94b319d5);
    random = seed ^ UINT64_C(0xd8c75aa41eda13e7);
    for (i = 0; i < count; ++i) {
        samples[i].category = (unsigned)(i & 1u);
    }
    for (i = (size_t)count - 1u; i != 0; --i) {
        const size_t j = (size_t)(test_random(&shuffle) % (i + 1u));
        const unsigned category = samples[i].category;

        samples[i].category = samples[j].category;
        samples[j].category = category;
    }
    for (i = 0; i < WARMUP; ++i) {
        (void)measure(&f, op, samples[i].category, &random);
    }
    for (i = 0; i < count; ++i) {
        samples[i].ticks = measure(&f, op, samples[i].category, &random);
    }
    printf("operation,%s\ncontext,%s\nbackend,%s\ncompiler,%s\nconfig,%s\nseed,%" PRIu64
           "\nclock,%s\nticks_per_second,%" PRIu64 "\n",
           op->name, argv[2], timing_backend(), SECP521R1_TIMING_COMPILER,
           SECP521R1_TIMING_CONFIG, seed, clock_name, ticks_per_second());
    puts("class,ticks");
    for (i = 0; i < count; ++i) {
        printf("%u,%" PRIu64 "\n", samples[i].category, samples[i].ticks);
    }
    free(samples);
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    return ferror(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
