#include "bench_openssl.h"

#include <string.h>

enum { OPERATIONS = 5, SAMPLES = 10,
       OPENSSL_SIGNATURE_CAPACITY = SECP521R1_DER_SIGNATURE_MAX_BYTES + 2 };

typedef struct {
    uint8_t secret[SECP521R1_SECKEY_BYTES];
    uint8_t digest[SECP521R1_SHA512_BYTES];
    uint8_t der[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    size_t der_length;
    secp521r1_pubkey pubkey;
    const secp521r1_context *blinded;
    EVP_PKEY_CTX *signer, *verifier;
} ecdsa_case;

static int sign_der(const secp521r1_context *context, const ecdsa_case *input,
                    uint8_t *out, size_t *length) {
    secp521r1_ecdsa_signature signature;

    return secp521r1_ecdsa_sign_sha512_with_context(context, &signature, input->digest, input->secret)
        && secp521r1_ecdsa_signature_serialize_der(out, length, &signature);
}

static int sign_library(const ecdsa_case *input) {
    uint8_t der[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    size_t length = sizeof(der);

    return sign_der(NULL, input, der, &length);
}

static int sign_blinded(const ecdsa_case *input) {
    uint8_t der[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    size_t length = sizeof(der);

    return sign_der(input->blinded, input, der, &length);
}

static int sign_openssl(const ecdsa_case *input) {
    uint8_t der[OPENSSL_SIGNATURE_CAPACITY];
    size_t length = sizeof(der);

    return EVP_PKEY_sign(input->signer, der, &length, input->digest, sizeof(input->digest)) > 0;
}

static int verify_library(const ecdsa_case *input) {
    secp521r1_ecdsa_signature signature;

    return secp521r1_ecdsa_signature_parse_der(&signature, input->der, input->der_length)
        && secp521r1_ecdsa_verify_sha512(&signature, input->digest, &input->pubkey);
}

static int verify_openssl(const ecdsa_case *input) {
    return EVP_PKEY_verify(input->verifier, input->der, input->der_length,
                           input->digest, sizeof(input->digest)) > 0;
}

static void prepare_case(ecdsa_case *input, unsigned index, const secp521r1_context *context) {
    EVP_PKEY *key;
    uint8_t der[OPENSSL_SIGNATURE_CAPACITY];
    size_t length = sizeof(der);
    secp521r1_ecdsa_signature signature;
    int signature_capacity;
    unsigned i;

    benchmark_secret(input->secret, index);
    input->blinded = context;
    for (i = 0; i < sizeof(input->digest); ++i) {
        input->digest[i] = (uint8_t)(23u * i + 37u * index);
    }
    check(secp521r1_ec_pubkey_create(&input->pubkey, input->secret));
    key = import_key(input->secret, &input->pubkey);
    signature_capacity = EVP_PKEY_get_size(key);
    check(signature_capacity > 0 && signature_capacity <= OPENSSL_SIGNATURE_CAPACITY);
    input->signer = EVP_PKEY_CTX_new(key, NULL);
    input->verifier = EVP_PKEY_CTX_new(key, NULL);
    EVP_PKEY_free(key);
    check(input->signer != NULL && input->verifier != NULL);
    check(EVP_PKEY_sign_init(input->signer) > 0 && EVP_PKEY_CTX_set_signature_md(input->signer, EVP_sha512()) > 0);
    check(EVP_PKEY_verify_init(input->verifier) > 0 && EVP_PKEY_CTX_set_signature_md(input->verifier, EVP_sha512()) > 0);

    input->der_length = sizeof(input->der);
    check(sign_der(NULL, input, input->der, &input->der_length));
    check(verify_library(input) && verify_openssl(input));
    check(sign_der(input->blinded, input, der, &length) && length == input->der_length
        && memcmp(der, input->der, length) == 0);
    length = sizeof(der);
    check(EVP_PKEY_sign(input->signer, der, &length, input->digest, sizeof(input->digest)) > 0);
    check(secp521r1_ecdsa_signature_parse_der(&signature, der, length));
    secp521r1_ecdsa_signature_normalize(&signature, &signature);
    check(secp521r1_ecdsa_verify_sha512(&signature, input->digest, &input->pubkey));
}

int main(int argc, char **argv) {
    static const struct {
        const char *name;
        int (*run)(const ecdsa_case *);
    } operations[OPERATIONS] = {
        {"libsecp521r1 sign", sign_library}, {"libsecp521r1 blinded", sign_blinded},
        {"OpenSSL EVP sign", sign_openssl},
        {"libsecp521r1 verify", verify_library}, {"OpenSSL EVP verify", verify_openssl}
    };
    const unsigned long iterations = comparison_iterations(argc, argv);
    ecdsa_case input[CASES];
    double samples[OPERATIONS][SAMPLES];
    void *storage;
    secp521r1_context *context = benchmark_context(&storage);
    unsigned i, sample, position;

    for (i = 0; i < CASES; ++i) {
        prepare_case(&input[i], i, context);
    }
    for (sample = 0; iterations != 0 && sample < SAMPLES; ++sample) {
        for (position = 0; position < OPERATIONS; ++position) {
            const unsigned index = (position + sample) % OPERATIONS;
            unsigned long tick;
            int ok = 1;
            const clock_t start = clock();
            clock_t stop;

            for (tick = 0; tick < iterations; ++tick) {
                ok &= operations[index].run(&input[tick % CASES]);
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
        puts("OpenSSL ECDSA comparisons passed.");
    }
    for (i = 0; i < CASES; ++i) {
        EVP_PKEY_CTX_free(input[i].signer);
        EVP_PKEY_CTX_free(input[i].verifier);
    }
    secp521r1_context_preallocated_destroy(context);
    free(storage);
    return EXIT_SUCCESS;
}
