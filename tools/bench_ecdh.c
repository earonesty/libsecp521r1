#include "bench_openssl.h"

#include <string.h>

enum { OPERATIONS = 3, SAMPLES = 6 };

typedef struct {
    uint8_t secret[SECP521R1_SECKEY_BYTES];
    secp521r1_pubkey peer;
    const secp521r1_context *blinded;
    EVP_PKEY_CTX *openssl;
} ecdh_case;

static int raw(const ecdh_case *input, uint8_t out[SECP521R1_ECDH_BYTES]) {
    return secp521r1_ecdh_raw(out, &input->peer, input->secret);
}

static int blinded(const ecdh_case *input, uint8_t out[SECP521R1_ECDH_BYTES]) {
    return secp521r1_ecdh_raw_with_context(input->blinded, out, &input->peer, input->secret);
}

static int openssl(const ecdh_case *input, uint8_t out[SECP521R1_ECDH_BYTES]) {
    size_t length = SECP521R1_ECDH_BYTES;

    return EVP_PKEY_derive(input->openssl, out, &length) > 0 && length == SECP521R1_ECDH_BYTES;
}

int main(int argc, char **argv) {
    static const struct {
        const char *name;
        int (*run)(const ecdh_case *, uint8_t *);
    } operations[OPERATIONS] = {
        {"libsecp521r1 raw", raw}, {"libsecp521r1 blinded", blinded}, {"OpenSSL EVP", openssl}
    };
    const unsigned long iterations = comparison_iterations(argc, argv);
    uint8_t peer_secret[SECP521R1_SECKEY_BYTES] = {0};
    ecdh_case input[CASES];
    double samples[OPERATIONS][SAMPLES];
    void *storage;
    secp521r1_context *context = benchmark_context(&storage);
    unsigned i, sample, position;

    for (i = 0; i < CASES; ++i) {
        secp521r1_pubkey pubkey;
        EVP_PKEY *private_key, *peer;
        uint8_t reference[SECP521R1_ECDH_BYTES], actual[sizeof(reference)];

        /* Four reproducible full-width scalars and distinct peers. */
        benchmark_secret(input[i].secret, i);
        peer_secret[sizeof(peer_secret) - 1] = (uint8_t)(37u + 12u * i);
        input[i].blinded = context;
        check(secp521r1_ec_pubkey_create(&pubkey, input[i].secret));
        check(secp521r1_ec_pubkey_create(&input[i].peer, peer_secret));
        private_key = import_key(input[i].secret, &pubkey);
        peer = import_key(NULL, &input[i].peer);
        input[i].openssl = EVP_PKEY_CTX_new(private_key, NULL);
        check(input[i].openssl != NULL && EVP_PKEY_derive_init(input[i].openssl) > 0
            && EVP_PKEY_derive_set_peer(input[i].openssl, peer) > 0);
        EVP_PKEY_free(peer);
        EVP_PKEY_free(private_key);
        check(openssl(&input[i], reference));
        check(raw(&input[i], actual) && memcmp(actual, reference, sizeof(actual)) == 0);
        check(blinded(&input[i], actual) && memcmp(actual, reference, sizeof(actual)) == 0);
    }
    for (sample = 0; iterations != 0 && sample < SAMPLES; ++sample) {
        for (position = 0; position < OPERATIONS; ++position) {
            const unsigned index = (position + sample) % OPERATIONS;
            uint8_t out[SECP521R1_ECDH_BYTES];
            unsigned long tick;
            int ok = 1;
            const clock_t start = clock();
            clock_t stop;

            for (tick = 0; tick < iterations; ++tick) {
                ok &= operations[index].run(&input[tick % CASES], out);
            }
            stop = clock();
            check(ok);
            samples[index][sample] = 1e6 * bench_seconds_per_op(start, stop, iterations);
        }
    }
    if (iterations != 0) {
        report_header(iterations, SAMPLES);
        for (i = 0; i < OPERATIONS; ++i) {
            report_samples(operations[i].name, samples[i], SAMPLES);
        }
    } else {
        puts("OpenSSL ECDH comparisons passed.");
    }
    for (i = 0; i < CASES; ++i) {
        EVP_PKEY_CTX_free(input[i].openssl);
    }
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    return EXIT_SUCCESS;
}
