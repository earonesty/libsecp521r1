#include "secp521r1.h"
#include "bench.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <string.h>

enum { CASES = 4, SAMPLES = 6, OPERATIONS = 3 };

typedef struct {
    uint8_t secret[SECP521R1_SECKEY_BYTES];
    secp521r1_pubkey peer;
    const secp521r1_context *blinded;
    EVP_PKEY_CTX *openssl;
} ecdh_case;

static void check(int ok) {
    if (!ok) {
        fputs("ECDH benchmark setup, comparison or measurement failed\n", stderr);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

static EVP_PKEY *import_key(const uint8_t *secret, const secp521r1_pubkey *pubkey) {
    uint8_t encoded[SECP521R1_UNCOMPRESSED_BYTES];
    size_t length = sizeof(encoded);
    EVP_PKEY_CTX *importer = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params;
    BIGNUM *private_value = NULL;

    check(importer != NULL && builder != NULL && EVP_PKEY_fromdata_init(importer) > 0);
    check(secp521r1_ec_pubkey_serialize(encoded, &length, pubkey, SECP521R1_EC_UNCOMPRESSED));
    check(OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, "secp521r1", 0));
    check(OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, encoded, length));
    if (secret != NULL) {
        private_value = BN_bin2bn(secret, SECP521R1_SECKEY_BYTES, NULL);
        check(private_value != NULL && OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, private_value));
    }
    params = OSSL_PARAM_BLD_to_param(builder);
    check(params != NULL && EVP_PKEY_fromdata(importer, &key,
        secret == NULL ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR, params) > 0);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_clear_free(private_value);
    EVP_PKEY_CTX_free(importer);
    return key;
}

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

static int compare_double(const void *a, const void *b) {
    const double x = *(const double *)a, y = *(const double *)b;

    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    static const struct {
        const char *name;
        int (*run)(const ecdh_case *, uint8_t *);
    } operations[OPERATIONS] = {
        {"libsecp521r1 raw", raw}, {"libsecp521r1 blinded", blinded}, {"OpenSSL EVP", openssl}
    };
    const unsigned long iterations = bench_iterations(argc, argv, 200ul);
    const uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES] = {1};
    uint8_t peer_secret[SECP521R1_SECKEY_BYTES] = {0};
    ecdh_case input[CASES];
    double samples[OPERATIONS][SAMPLES];
    const size_t context_size = secp521r1_context_preallocated_size();
    void *storage = malloc(context_size);
    secp521r1_context *context = secp521r1_context_preallocated_create(storage, context_size);
    unsigned i, sample, position;

    check(context != NULL && secp521r1_context_randomize(context, seed));
    for (i = 0; i < CASES; ++i) {
        secp521r1_pubkey pubkey;
        EVP_PKEY *private_key, *peer;
        uint8_t reference[SECP521R1_ECDH_BYTES], actual[sizeof(reference)];
        unsigned j;

        /* Four reproducible full-width scalars and distinct peers. */
        input[i].secret[0] = 1;
        for (j = 1; j < sizeof(input[i].secret); ++j) {
            input[i].secret[j] = (uint8_t)(29u * j + 71u * i);
        }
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
    for (sample = 0; sample < SAMPLES; ++sample) {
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
    printf("%s\n%d samples, %lu iterations per sample\n", OpenSSL_version(OPENSSL_VERSION), SAMPLES, iterations);
    puts("Implementation          Min (us/op)   Median (us/op)   Max (us/op)");
    for (i = 0; i < OPERATIONS; ++i) {
        qsort(samples[i], SAMPLES, sizeof(samples[i][0]), compare_double);
        printf("%-21s %13.1f %16.1f %13.1f\n", operations[i].name, samples[i][0],
               (samples[i][SAMPLES / 2 - 1] + samples[i][SAMPLES / 2]) / 2,
               samples[i][SAMPLES - 1]);
    }
    for (i = 0; i < CASES; ++i) {
        EVP_PKEY_CTX_free(input[i].openssl);
    }
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    return EXIT_SUCCESS;
}
