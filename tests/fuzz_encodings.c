#include "secp521r1.h"

#include <stdlib.h>
#include <string.h>

static void require(int result) {
    if (!result) {
        abort();
    }
}

static void fuzz_public_key(const uint8_t *data, size_t size) {
    secp521r1_pubkey key, reparsed;
    secp521r1_xonly_pubkey from_full, from_x;
    uint8_t compressed[SECP521R1_COMPRESSED_BYTES];
    uint8_t uncompressed[SECP521R1_UNCOMPRESSED_BYTES];
    uint8_t copy[sizeof(uncompressed)];
    size_t compressed_size = sizeof(compressed), uncompressed_size = sizeof(uncompressed);
    size_t copy_size = sizeof(copy);
    int parity;

    if (size == SECP521R1_XONLY_BYTES && secp521r1_xonly_pubkey_parse(&from_x, data)) {
        require(secp521r1_xonly_pubkey_serialize(copy, &from_x));
        require(memcmp(data, copy, size) == 0);
    }

    if (!secp521r1_ec_pubkey_parse(&key, data, size)) {
        return;
    }
    require(secp521r1_ec_pubkey_serialize(uncompressed, &uncompressed_size, &key, SECP521R1_EC_UNCOMPRESSED));
    require(uncompressed_size == sizeof(uncompressed));
    require(secp521r1_ec_pubkey_serialize(compressed, &compressed_size, &key, SECP521R1_EC_COMPRESSED));
    require(compressed_size == sizeof(compressed));
    require(secp521r1_xonly_pubkey_from_pubkey(&from_full, &parity, &key));
    require(parity == (compressed[0] & 1));
    require(secp521r1_xonly_pubkey_parse(&from_x, compressed + 1));
    require(secp521r1_xonly_pubkey_cmp(&from_full, &from_x) == 0);
    require((size == compressed_size && memcmp(data, compressed, size) == 0) ||
            (size == uncompressed_size && memcmp(data, uncompressed, size) == 0));
    require(secp521r1_ec_pubkey_parse(&reparsed, compressed, compressed_size));
    require(secp521r1_ec_pubkey_serialize(copy, &copy_size, &reparsed, SECP521R1_EC_UNCOMPRESSED));
    require(copy_size == sizeof(copy) && memcmp(uncompressed, copy, copy_size) == 0);
}

static void fuzz_signature(const uint8_t *data, size_t size) {
    secp521r1_ecdsa_signature signature, reparsed;
    uint8_t compact[SECP521R1_COMPACT_SIGNATURE_BYTES], copy[sizeof(compact)];
    uint8_t der[SECP521R1_DER_SIGNATURE_MAX_BYTES];
    size_t der_size = sizeof(der);
    const int from_der = secp521r1_ecdsa_signature_parse_der(&signature, data, size);

    if (!from_der && (size != sizeof(compact) || !secp521r1_ecdsa_signature_parse_compact(&signature, data))) {
        return;
    }
    require(secp521r1_ecdsa_signature_serialize_der(der, &der_size, &signature));
    require(der_size <= sizeof(der));
    require(secp521r1_ecdsa_signature_serialize_compact(compact, &signature));
    if (from_der) {
        require(der_size == size && memcmp(data, der, size) == 0);
    } else {
        require(memcmp(data, compact, size) == 0);
    }
    require(secp521r1_ecdsa_signature_parse_der(&reparsed, der, der_size));
    require(secp521r1_ecdsa_signature_serialize_compact(copy, &reparsed));
    require(memcmp(compact, copy, sizeof(compact)) == 0);
    require(secp521r1_ecdsa_signature_parse_compact(&reparsed, compact));
    secp521r1_ecdsa_signature_normalize(&reparsed, &reparsed);
    require(secp521r1_ecdsa_signature_normalize(NULL, &reparsed) == 0);
    require(secp521r1_ecdsa_signature_serialize_compact(copy, &reparsed));
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_public_key(data, size);
    fuzz_signature(data, size);
    return 0;
}
