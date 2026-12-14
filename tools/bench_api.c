#include "secp521r1.h"
#include "bench.h"

enum { SAMPLES = 5, CASES = 4 };

typedef struct {
    secp521r1_pubkey key, peer;
    secp521r1_ecdsa_signature signature;
    uint8_t secret[SECP521R1_SECKEY_BYTES], digest[SECP521R1_SHA512_BYTES];
    int recovery_id;
} bench_case;

static int create_key(const bench_case *input) {
    secp521r1_pubkey out;

    return secp521r1_ec_pubkey_create(&out, input->secret);
}

static int sign(const bench_case *input) {
    secp521r1_ecdsa_signature out;

    return secp521r1_ecdsa_sign_sha512(&out, input->digest, input->secret);
}

static int verify(const bench_case *input) {
    return secp521r1_ecdsa_verify_sha512(&input->signature, input->digest, &input->key);
}

static int recover(const bench_case *input) {
    secp521r1_pubkey out;

    return secp521r1_ecdsa_recover_sha512(&out, &input->signature, input->recovery_id, input->digest);
}

static int ecdh(const bench_case *input) {
    uint8_t out[SECP521R1_ECDH_BYTES];

    return secp521r1_ecdh_raw(out, &input->peer, input->secret);
}

static int double_compare(const void *a, const void *b) {
    const double x = *(const double *)a;
    const double y = *(const double *)b;

    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    static const struct {
        const char *name;
        int (*operation)(const bench_case *);
    } operations[] = {
        {"Key creation", create_key},
        {"ECDSA sign", sign},
        {"ECDSA verify", verify},
        {"ECDSA recover", recover},
        {"Raw ECDH", ecdh}
    };
    const unsigned long iterations = bench_iterations(argc, argv, 200ul);
    uint8_t peer_secret[SECP521R1_SECKEY_BYTES] = {0};
    bench_case input[CASES];
    unsigned c, i, sample;

    peer_secret[sizeof(peer_secret) - 1] = 37;
    for (c = 0; c < CASES; ++c) {
        /* Deterministic, public benchmark data. */
        input[c].secret[0] = 1;
        for (i = 1; i < sizeof(input[c].secret); ++i) {
            input[c].secret[i] = (uint8_t)(i * 29u + c * 71u);
        }
        for (i = 0; i < sizeof(input[c].digest); ++i) {
            input[c].digest[i] = (uint8_t)(i * 53u + c * 19u);
        }
        if (!secp521r1_ec_pubkey_create(&input[c].key, input[c].secret) ||
            !secp521r1_ec_pubkey_create(&input[c].peer, peer_secret) ||
            !secp521r1_ecdsa_sign_recoverable_sha512(&input[c].signature, &input[c].recovery_id,
                                                    input[c].digest, input[c].secret)) {
            fputs("Benchmark setup failed\n", stderr);
            return EXIT_FAILURE;
        }
    }
    printf("%u samples, %lu iterations per sample\n", SAMPLES, iterations);
    puts("Operation          Min (us/op)   Median (us/op)   Max (us/op)");
    for (i = 0; i < sizeof(operations) / sizeof(operations[0]); ++i) {
        double times[SAMPLES];
        int ok = 1;

        for (sample = 0; sample < SAMPLES; ++sample) {
            unsigned long tick;
            const clock_t start = clock();
            clock_t stop;

            for (tick = 0; tick < iterations; ++tick) {
                ok &= operations[i].operation(&input[tick % CASES]);
            }
            stop = clock();
            times[sample] = 1e6 * bench_seconds_per_op(start, stop, iterations);
        }
        if (!ok) {
            fprintf(stderr, "%s failed during benchmark\n", operations[i].name);
            return EXIT_FAILURE;
        }
        qsort(times, SAMPLES, sizeof(times[0]), double_compare);
        printf("%-16s %13.1f %16.1f %13.1f\n",
               operations[i].name, times[0], times[SAMPLES / 2], times[SAMPLES - 1]);
    }
    return EXIT_SUCCESS;
}
