#ifndef SECP521R1_BENCH_OPENSSL_H
#define SECP521R1_BENCH_OPENSSL_H

#include "secp521r1.h"
#include "bench.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <string.h>

enum { CASES = 4 };
static const uint8_t benchmark_seed[SECP521R1_CONTEXT_SEED_BYTES] = {1};

static unsigned long comparison_iterations(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--check") == 0) {
        return 0;
    }
    return bench_iterations(argc, argv, 200ul);
}

static void check(int ok) {
    if (!ok) {
        fputs("OpenSSL comparison benchmark setup, comparison or measurement failed\n", stderr);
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

static int compare_double(const void *a, const void *b) {
    const double x = *(const double *)a, y = *(const double *)b;

    return (x > y) - (x < y);
}

static double median_samples(double samples[], unsigned count) {
    qsort(samples, count, sizeof(samples[0]), compare_double);
    return (samples[count / 2 - 1] + samples[count / 2]) / 2;
}

static void report_samples(const char *name, double samples[], unsigned count) {
    const double median = median_samples(samples, count);

    printf("%-21s %13.1f %16.1f %13.1f\n", name, samples[0],
           median, samples[count - 1]);
}

static void report_header(unsigned long iterations, unsigned samples) {
    printf("%s\n%u samples, %lu iterations per sample\n", OpenSSL_version(OPENSSL_VERSION), samples, iterations);
    puts("Implementation          Min (us/op)   Median (us/op)   Max (us/op)");
}

static void benchmark_secret(uint8_t out[SECP521R1_SECKEY_BYTES], unsigned index) {
    unsigned i;

    out[0] = 1;
    for (i = 1; i < SECP521R1_SECKEY_BYTES; ++i) {
        out[i] = (uint8_t)(29u * i + 71u * index);
    }
}

static inline secp521r1_context *benchmark_context(void **storage) {
    const size_t size = secp521r1_context_preallocated_size();
    secp521r1_context *context;

    *storage = malloc(size);
    check(*storage != NULL);
    context = secp521r1_context_preallocated_create(*storage, size);
    check(context != NULL && secp521r1_context_randomize(context, benchmark_seed));
    return context;
}

#endif
