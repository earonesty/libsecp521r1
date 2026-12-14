#ifdef SECP521R1_HAVE_DLMOPEN
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#endif

#include "bench_openssl.h"

enum { MAX_OPERATIONS = 5, MAX_SAMPLES = 20 };
enum { CURRENT_RAW, CURRENT_BLINDED, OPENSSL, BASELINE_RAW, BASELINE_BLINDED };

typedef int (*ecdh_raw_fn)(uint8_t *, const secp521r1_pubkey *, const uint8_t *);
typedef int (*ecdh_blinded_fn)(const secp521r1_context *, uint8_t *, const secp521r1_pubkey *, const uint8_t *);
typedef int (*parse_fn)(secp521r1_pubkey *, const uint8_t *, size_t);
typedef size_t (*context_size_fn)(void);
typedef secp521r1_context *(*context_create_fn)(void *, size_t);
typedef void (*context_destroy_fn)(secp521r1_context *);
typedef int (*context_randomize_fn)(secp521r1_context *, const uint8_t *);

typedef struct {
    ecdh_raw_fn raw;
    ecdh_blinded_fn blinded;
    parse_fn parse;
    context_destroy_fn destroy;
    void *storage;
    secp521r1_context *context;
} revision;

typedef struct {
    uint8_t secret[SECP521R1_SECKEY_BYTES];
    secp521r1_pubkey peer[2];
    EVP_PKEY_CTX *openssl;
} ecdh_case;

typedef struct {
    const char *name;
    int (*run)(const ecdh_case *, const revision *, unsigned, uint8_t *);
    unsigned revision_index;
} operation;

static int raw(const ecdh_case *input, const revision *library, unsigned index, uint8_t *out) {
    return library->raw(out, &input->peer[index], input->secret);
}

static int blinded(const ecdh_case *input, const revision *library, unsigned index, uint8_t *out) {
    return library->blinded(library->context, out, &input->peer[index], input->secret);
}

static int openssl(const ecdh_case *input, const revision *library, unsigned index, uint8_t *out) {
    size_t length = SECP521R1_ECDH_BYTES;

    (void)library;
    (void)index;
    return EVP_PKEY_derive(input->openssl, out, &length) > 0 && length == SECP521R1_ECDH_BYTES;
}

static int perform(const operation *op, const ecdh_case *input, const revision libraries[2],
                   uint8_t out[SECP521R1_ECDH_BYTES]) {
    return op->run(input, &libraries[op->revision_index], op->revision_index, out);
}

#ifdef SECP521R1_HAVE_DLMOPEN
static void *baseline_symbol(void *handle, const char *name) {
    void *address = dlsym(handle, name);

    if (address == NULL) {
        fprintf(stderr, "Missing baseline symbol %s: %s\n", name, dlerror());
        exit(EXIT_FAILURE);
    }
    return address;
}
#endif

static void *load_baseline(revision *library, const char *path) {
#ifdef SECP521R1_HAVE_DLMOPEN
    context_size_fn size_fn;
    context_create_fn create;
    context_randomize_fn randomize;
    size_t size;
    Lmid_t namespace_id;
    void *handle = dlmopen(LM_ID_NEWLM, path, RTLD_NOW | RTLD_LOCAL);

    if (handle == NULL) {
        fprintf(stderr, "Could not load ECDH baseline %s: %s\n", path, dlerror());
        exit(EXIT_FAILURE);
    }
    if (dlinfo(handle, RTLD_DI_LMID, &namespace_id) != 0 || namespace_id == LM_ID_BASE) {
        fputs("ECDH baseline must use its own symbol namespace.\n", stderr);
        exit(EXIT_FAILURE);
    }
    library->raw = (ecdh_raw_fn)baseline_symbol(handle, "secp521r1_ecdh_raw");
    library->blinded = (ecdh_blinded_fn)baseline_symbol(handle, "secp521r1_ecdh_raw_with_context");
    library->parse = (parse_fn)baseline_symbol(handle, "secp521r1_ec_pubkey_parse");
    size_fn = (context_size_fn)baseline_symbol(handle, "secp521r1_context_preallocated_size");
    create = (context_create_fn)baseline_symbol(handle, "secp521r1_context_preallocated_create");
    library->destroy = (context_destroy_fn)baseline_symbol(handle, "secp521r1_context_preallocated_destroy");
    randomize = (context_randomize_fn)baseline_symbol(handle, "secp521r1_context_randomize");
    size = size_fn();
    library->storage = malloc(size);
    check(library->storage != NULL);
    library->context = create(library->storage, size);
    check(library->context != NULL && randomize(library->context, benchmark_seed));
    return handle;
#else
    (void)library;
    (void)path;
    fputs("Isolated baseline loading is unavailable on this build.\n", stderr);
    exit(EXIT_FAILURE);
#endif
}

static double paired_delta(const double *current, const double *baseline, unsigned count) {
    double changes[MAX_SAMPLES];
    unsigned i;

    for (i = 0; i < count; ++i) {
        changes[i] = 100.0 * (current[i] / baseline[i] - 1.0);
    }
    return median_samples(changes, count);
}

int main(int argc, char **argv) {
    static const operation operations[MAX_OPERATIONS] = {
        {"libsecp521r1 raw", raw, 0}, {"libsecp521r1 blinded", blinded, 0}, {"OpenSSL EVP", openssl, 0},
        {"Baseline raw", raw, 1}, {"Baseline blinded", blinded, 1}
    };
    const char *baseline = NULL;
    unsigned long iterations;
    uint8_t peer_secret[SECP521R1_SECKEY_BYTES] = {0};
    ecdh_case input[CASES];
    double samples[MAX_OPERATIONS][MAX_SAMPLES];
    revision libraries[2] = {
        {secp521r1_ecdh_raw, secp521r1_ecdh_raw_with_context, secp521r1_ec_pubkey_parse,
         secp521r1_context_preallocated_destroy, NULL, NULL},
        {0}
    };
    void *baseline_handle = NULL;
    unsigned i, sample, position, operations_count = 3, samples_count = 6;

    if (argc >= 2 && strcmp(argv[1], "--baseline") == 0) {
        char *count_args[] = {argv[0], argc == 4 ? argv[3] : NULL, NULL};

        if (argc < 3 || argc > 4) {
            fprintf(stderr, "Usage: %s --baseline /path/to/libsecp521r1.so [iterations|--check]\n", argv[0]);
            return EXIT_FAILURE;
        }
        baseline = argv[2];
        iterations = comparison_iterations(argc - 2, count_args);
        baseline_handle = load_baseline(&libraries[1], baseline);
        operations_count = MAX_OPERATIONS;
        samples_count = MAX_SAMPLES;
    } else {
        iterations = comparison_iterations(argc, argv);
    }
    libraries[0].context = benchmark_context(&libraries[0].storage);
    for (i = 0; i < CASES; ++i) {
        secp521r1_pubkey pubkey;
        EVP_PKEY *private_key, *peer;
        uint8_t reference[SECP521R1_ECDH_BYTES], actual[sizeof(reference)];

        /* Four reproducible full-width scalars and distinct peers. */
        benchmark_secret(input[i].secret, i);
        peer_secret[sizeof(peer_secret) - 1] = (uint8_t)(37u + 12u * i);
        check(secp521r1_ec_pubkey_create(&pubkey, input[i].secret));
        check(secp521r1_ec_pubkey_create(&input[i].peer[0], peer_secret));
        private_key = import_key(input[i].secret, &pubkey);
        peer = import_key(NULL, &input[i].peer[0]);
        input[i].openssl = EVP_PKEY_CTX_new(private_key, NULL);
        check(input[i].openssl != NULL && EVP_PKEY_derive_init(input[i].openssl) > 0
            && EVP_PKEY_derive_set_peer(input[i].openssl, peer) > 0);
        EVP_PKEY_free(peer);
        EVP_PKEY_free(private_key);
        if (baseline_handle != NULL) {
            uint8_t encoded[SECP521R1_UNCOMPRESSED_BYTES];
            size_t length = sizeof(encoded);

            check(secp521r1_ec_pubkey_serialize(encoded, &length, &input[i].peer[0], SECP521R1_EC_UNCOMPRESSED));
            check(libraries[1].parse(&input[i].peer[1], encoded, length));
        }
        check(perform(&operations[OPENSSL], &input[i], libraries, reference));
        for (position = 0; position < operations_count; ++position) {
            if (position != OPENSSL) {
                check(perform(&operations[position], &input[i], libraries, actual) &&
                      memcmp(actual, reference, sizeof(actual)) == 0);
            }
        }
    }
    for (sample = 0; iterations != 0 && sample < samples_count; ++sample) {
        for (position = 0; position < operations_count; ++position) {
            const unsigned index = (position + sample) % operations_count;
            uint8_t out[SECP521R1_ECDH_BYTES];
            unsigned long tick;
            int ok = 1;
            const clock_t start = clock();
            clock_t stop;

            for (tick = 0; tick < iterations; ++tick) {
                ok &= perform(&operations[index], &input[tick % CASES], libraries, out);
            }
            stop = clock();
            check(ok);
            samples[index][sample] = 1e6 * bench_seconds_per_op(start, stop, iterations);
        }
    }
    if (iterations != 0) {
        const double raw_evp_delta = paired_delta(samples[CURRENT_RAW], samples[OPENSSL], samples_count);
        const double blinded_evp_delta = paired_delta(samples[CURRENT_BLINDED], samples[OPENSSL], samples_count);
        double raw_delta = 0, blinded_delta = 0;

        /* The latency table sorts each row in place. Compute paired
         * deltas first, while the corresponding samples still align. */
        if (baseline_handle != NULL) {
            printf("Baseline: %s\n", baseline);
            raw_delta = paired_delta(samples[CURRENT_RAW], samples[BASELINE_RAW], samples_count);
            blinded_delta = paired_delta(samples[CURRENT_BLINDED], samples[BASELINE_BLINDED], samples_count);
        }
        report_header(iterations, samples_count);
        for (i = 0; i < operations_count; ++i) {
            report_samples(operations[i].name, samples[i], samples_count);
        }
        printf("Median paired time change vs OpenSSL EVP: raw %+.2f%%, blinded %+.2f%%\n",
               raw_evp_delta, blinded_evp_delta);
        if (baseline_handle != NULL) {
            printf("Median paired time change vs baseline: raw %+.2f%%, blinded %+.2f%%\n",
                   raw_delta, blinded_delta);
        }
    } else {
        puts(baseline_handle != NULL ? "Baseline and OpenSSL ECDH comparisons passed."
                                     : "OpenSSL ECDH comparisons passed.");
    }
    for (i = 0; i < CASES; ++i) {
        EVP_PKEY_CTX_free(input[i].openssl);
    }
    for (i = 0; i < 2 && libraries[i].context != NULL; ++i) {
        libraries[i].destroy(libraries[i].context);
        free(libraries[i].storage);
    }
#ifdef SECP521R1_HAVE_DLMOPEN
    if (baseline_handle != NULL) {
        check(dlclose(baseline_handle) == 0);
    }
#endif
    return EXIT_SUCCESS;
}
