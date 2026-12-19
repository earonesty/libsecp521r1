#include <secp521r1.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A CSPRNG supplied by the application. Return 1 only after filling out. */
typedef int (*random_bytes_fn)(uint8_t *out, size_t length, void *data);

static int random_bytes(uint8_t *out, size_t length, void *data) {
    (void)data;
    return RAND_priv_bytes_ex(NULL, out, length, 0) == 1;
}

static int reseed(secp521r1_context *context, random_bytes_fn rng, void *data) {
    uint8_t seed[SECP521R1_CONTEXT_SEED_BYTES];
    int ok = rng(seed, sizeof(seed), data) && secp521r1_context_randomize(context, seed);

    OPENSSL_cleanse(seed, sizeof(seed));
    return ok;
}

static int generate_secret(uint8_t secret[SECP521R1_SECKEY_BYTES], random_bytes_fn rng, void *data) {
    unsigned attempt;

    for (attempt = 0; attempt < 128; ++attempt) {
        if (!rng(secret, SECP521R1_SECKEY_BYTES, data)) {
            break;
        }
        /* Draw uniformly in [0, 2^521), then reject zero and values >= n. */
        secret[0] &= 1;
        if (secp521r1_ec_seckey_verify(secret)) {
            return 1;
        }
    }
    OPENSSL_cleanse(secret, SECP521R1_SECKEY_BYTES);
    return 0;
}

static int check_signature(const secp521r1_context *context, random_bytes_fn rng, void *data) {
    /* The ES512 JWS signing input for {"alg":"ES512"} and payload "abc".
     * A real JWS implementation constructs these bytes according to RFC 7515. */
    static const char input[] = "eyJhbGciOiJFUzUxMiJ9.YWJj";
    uint8_t secret[SECP521R1_SECKEY_BYTES], digest[SECP521R1_SHA512_BYTES];
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES];
    secp521r1_pubkey trusted_key;
    secp521r1_ecdsa_signature signature, received;
    unsigned int digest_length;
    int ok = generate_secret(secret, rng, data) &&
        secp521r1_ec_pubkey_create_with_context(context, &trusted_key, secret) &&
        EVP_Digest(input, strlen(input), digest, &digest_length, EVP_sha512(), NULL) &&
        digest_length == sizeof(digest) &&
        secp521r1_ecdsa_sign_sha512_with_context(context, &signature, digest, secret) &&
        secp521r1_ecdsa_signature_serialize_compact(compact, &signature) &&
        secp521r1_ecdsa_signature_parse_compact(&received, compact) &&
        secp521r1_ecdsa_verify_sha512(&received, digest, &trusted_key);

    /* The test trusts the locally generated key. A receiver must obtain an
     * authenticated verification key and enforce the expected algorithm. */
    OPENSSL_cleanse(secret, sizeof(secret));
    return ok;
}

/* TLS 1.3 HKDF-Extract for a SHA-384 cipher suite, using the salt
 * supplied by the protocol's existing key schedule (RFC 8446 section 7.1).
 * The protocol owns the derived secret and its subsequent use/erasure. */
static int tls_handshake_extract(const secp521r1_context *context, uint8_t out[48],
                                 const secp521r1_pubkey *peer, const uint8_t *secret,
                                 const uint8_t derived_salt[48]) {
    uint8_t shared[SECP521R1_ECDH_BYTES];
    size_t length = 0;
    int ok = secp521r1_ecdh_raw_with_context(context, shared, peer, secret) &&
        EVP_Q_mac(NULL, "HMAC", NULL, "SHA384", NULL, derived_salt, 48,
                  shared, sizeof(shared), out, 48, &length) != NULL && length == 48;

    OPENSSL_cleanse(shared, sizeof(shared));
    if (!ok) {
        OPENSSL_cleanse(out, 48);
    }
    return ok;
}

static int check_exchange(const secp521r1_context *client, const secp521r1_context *server,
                          random_bytes_fn rng, void *data) {
    /* The known public TLS 1.3 no-PSK SHA-384 derived salt:
     * Derive-Secret(HKDF-Extract(zeros, zeros), "derived", ""). A real TLS
     * stack supplies this from its key schedule, including any PSK. */
    static const uint8_t salt[48] = {
        0x15, 0x91, 0xda, 0xc5, 0xcb, 0xbf, 0x03, 0x30, 0xa4, 0xa8, 0x4d, 0xe9,
        0xc7, 0x53, 0x33, 0x0e, 0x92, 0xd0, 0x1f, 0x0a, 0x88, 0x21, 0x4b, 0x44,
        0x64, 0x97, 0x2f, 0xd6, 0x68, 0x04, 0x9e, 0x93, 0xe5, 0x2f, 0x2b, 0x16,
        0xfa, 0xd9, 0x22, 0xfd, 0xc0, 0x58, 0x44, 0x78, 0x42, 0x8f, 0x28, 0x2b
    };
    uint8_t client_secret[SECP521R1_SECKEY_BYTES], server_secret[SECP521R1_SECKEY_BYTES];
    uint8_t client_wire[SECP521R1_UNCOMPRESSED_BYTES], server_wire[SECP521R1_UNCOMPRESSED_BYTES];
    uint8_t client_derived[48], server_derived[48];
    secp521r1_pubkey client_public, server_public, client_peer, server_peer;
    size_t client_length = sizeof(client_wire), server_length = sizeof(server_wire);

    /* Two locally controlled ephemeral keys stand in for TLS key shares.
     * TLS authentication, negotiation, transcripts and Finished verification
     * belong to the surrounding TLS state machine. */
    int ok = generate_secret(client_secret, rng, data) &&
        generate_secret(server_secret, rng, data) &&
        secp521r1_ec_pubkey_create_with_context(client, &client_public, client_secret) &&
        secp521r1_ec_pubkey_create_with_context(server, &server_public, server_secret) &&
        secp521r1_ec_pubkey_serialize(client_wire, &client_length, &client_public, SECP521R1_EC_UNCOMPRESSED) &&
        secp521r1_ec_pubkey_serialize(server_wire, &server_length, &server_public, SECP521R1_EC_UNCOMPRESSED) &&
        secp521r1_ec_pubkey_parse(&client_peer, server_wire, server_length) &&
        secp521r1_ec_pubkey_parse(&server_peer, client_wire, client_length) &&
        tls_handshake_extract(client, client_derived, &client_peer, client_secret, salt) &&
        tls_handshake_extract(server, server_derived, &server_peer, server_secret, salt) &&
        CRYPTO_memcmp(client_derived, server_derived, sizeof(client_derived)) == 0;

    OPENSSL_cleanse(server_derived, sizeof(server_derived));
    OPENSSL_cleanse(client_derived, sizeof(client_derived));
    OPENSSL_cleanse(server_secret, sizeof(server_secret));
    OPENSSL_cleanse(client_secret, sizeof(client_secret));
    return ok;
}

static int run_example(random_bytes_fn rng, void *data) {
    const size_t size = secp521r1_context_preallocated_size();
    void *storage = malloc(size), *clone_storage = malloc(size);
    secp521r1_context *context = NULL, *clone = NULL;
    int ok = 0;

    if (storage == NULL || clone_storage == NULL) {
        goto finish;
    }
    context = secp521r1_context_preallocated_create(storage, size);
    if (context == NULL || !reseed(context, rng, data)) {
        goto finish;
    }
    clone = secp521r1_context_preallocated_clone(context, clone_storage, size);
    if (clone == NULL || !reseed(clone, rng, data)) {
        goto finish;
    }
    ok = check_signature(context, rng, data) && check_exchange(context, clone, rng, data);

finish:
    secp521r1_context_preallocated_destroy(clone);
    secp521r1_context_preallocated_destroy(context);
    free(clone_storage);
    free(storage);
    return ok;
}

/* Failure injection for the installed-package tests. */
static int failing_rng(uint8_t *out, size_t length, void *data) {
    unsigned *calls_until_failure = (unsigned *)data;

    if (--*calls_until_failure == 0) {
        memset(out, 0xff, length);
        return 0;
    }
    return random_bytes(out, length, NULL);
}

/* Supply two out-of-range candidates to exercise rejection, then a valid
 * public test scalar. Used only by the installed-package test. */
static int rejection_rng(uint8_t *out, size_t length, void *data) {
    unsigned *attempt = (unsigned *)data;

    ++*attempt;
    if (*attempt > 3 || length != SECP521R1_SECKEY_BYTES) {
        return 0;
    }
    memset(out, *attempt == 2 ? 0xff : 0, length);
    if (*attempt == 3) {
        out[length - 1] = 1;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--test-rng-failure") == 0) {
        unsigned fail_at, attempt = 0;
        uint8_t candidate[SECP521R1_SECKEY_BYTES];
        int accepted = generate_secret(candidate, rejection_rng, &attempt);

        OPENSSL_cleanse(candidate, sizeof(candidate));
        if (!accepted || attempt != 3) {
            return EXIT_FAILURE;
        }

        /* Fail initial seed, clone reseed, and the first private-key draw. */
        for (fail_at = 1; fail_at <= 3; ++fail_at) {
            unsigned remaining = fail_at;
            if (run_example(failing_rng, &remaining) || remaining != 0) {
                return EXIT_FAILURE;
            }
        }
        puts("P-521 secure integration RNG rejection and failure paths passed");
        return EXIT_SUCCESS;
    }
    if (argc != 1 || !run_example(random_bytes, NULL)) {
        fputs("P-521 secure integration failed\n", stderr);
        return EXIT_FAILURE;
    }
    puts("P-521 secure integration passed");
    return EXIT_SUCCESS;
}
