/* ABI generation 0, introduced in release 0.1.0. Compile against the
 * installed header so that a size or alignment change fails this check. */
#include <stddef.h>
#include <secp521r1.h>

#define ABI_CHECK(name, test) typedef char abi_check_##name[(test) ? 1 : -1]
#define ABI_VALUE(type, size) \
    ABI_CHECK(type##_size, sizeof(type) == (size)); \
    struct alignment_##type { char prefix; type value; }; \
    ABI_CHECK(type##_alignment, offsetof(struct alignment_##type, value) == 1)

ABI_VALUE(secp521r1_pubkey, 132);
ABI_VALUE(secp521r1_xonly_pubkey, 132);
ABI_VALUE(secp521r1_keypair, 198);
ABI_VALUE(secp521r1_ecdsa_signature, 132);

ABI_CHECK(seckey_bytes, SECP521R1_SECKEY_BYTES == 66);
ABI_CHECK(compressed_bytes, SECP521R1_COMPRESSED_BYTES == 67);
ABI_CHECK(uncompressed_bytes, SECP521R1_UNCOMPRESSED_BYTES == 133);
ABI_CHECK(xonly_bytes, SECP521R1_XONLY_BYTES == 66);
ABI_CHECK(ecdh_bytes, SECP521R1_ECDH_BYTES == 66);
ABI_CHECK(sha512_bytes, SECP521R1_SHA512_BYTES == 64);
ABI_CHECK(compact_signature_bytes, SECP521R1_COMPACT_SIGNATURE_BYTES == 132);
ABI_CHECK(der_signature_max_bytes, SECP521R1_DER_SIGNATURE_MAX_BYTES == 139);
ABI_CHECK(context_seed_bytes, SECP521R1_CONTEXT_SEED_BYTES == 32);
ABI_CHECK(uncompressed, SECP521R1_EC_UNCOMPRESSED == 0);
ABI_CHECK(compressed, SECP521R1_EC_COMPRESSED == 1);
